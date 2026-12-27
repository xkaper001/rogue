// Package skills keeps the guides the agent can read. They come from a signed
// index. Rogue checks its signature and every file, and keeps a copy for when it
// is offline. A guide is only text: it cannot run anything or change a rule.
package skills

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// IndexURL is where the index is. Its signature is beside it, ending in ".sig".
const IndexURL = "https://skills.rogue.xkaper.dev/index.json"

// trusted lists the public keys that may sign the index, in base64. It is a list
// so that a key can be replaced: add the new one, release, then remove the old.
var trusted = []string{
	"a/YnB+nCcgLaWnX8hPg4t5Jckzmuxsq9jNLJDxbhaXM=", // a401737773719519, December 2026
}

// Trusted returns the keys built into Rogue.
func Trusted() (out []ed25519.PublicKey) {
	for _, t := range trusted {
		if k, err := base64.StdEncoding.DecodeString(t); err == nil && len(k) == ed25519.PublicKeySize {
			out = append(out, k)
		}
	}
	return out
}

const (
	mostIndex = 4 << 20
	mostFile  = 256 << 10
	mostFiles = 100
	mostRead  = 20_000 // bytes the agent gets of one guide
)

// Risks, from the least to the most.
const (
	Passive   = "passive"
	Active    = "active"
	Intrusive = "intrusive"
)

// Plugin is a set of guides about one tool or one kind of work.
type Plugin struct {
	ID          string   `json:"name"`
	Version     string   `json:"version"`
	Title       string   `json:"displayName"`
	Description string   `json:"description"`
	Risk        string   `json:"risk"`
	Tools       []Tool   `json:"tools"`       // it installs when one of them is found
	Servers     []string `json:"mcp"`         // or when the operator adds one of these MCP servers, such as burp
	ForEveryone bool     `json:"autoInstall"` // it installs always, if it is passive
	BaseURL     string   `json:"baseUrl"`     // the paths of the files follow it
	Skills      []Skill  `json:"skills"`
	Files       []File   `json:"files"`
}

// Tool is a program that a plugin is about.
type Tool struct {
	ID  string `json:"id"`
	Bin string `json:"bin"`
}

// Skill is one guide. Its text is in skills/<name>/SKILL.md.
type Skill struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Risk        string `json:"risk"`
}

// File is one text file of a plugin.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type index struct {
	Format   int       `json:"schema"`
	Released time.Time `json:"generated"`
	Plugins  []Plugin  `json:"plugins"`
}

// Installed is a plugin on this computer, as the signed index described it.
type Installed struct {
	Plugin
	On bool `json:"on"`
}

type state struct {
	Released time.Time            `json:"released"` // the newest index ever seen
	Checked  time.Time            `json:"checked"`
	Have     map[string]Installed `json:"have"`
}

// Store is the folder with the guides.
type Store struct {
	Dir    string
	Keys   []ed25519.PublicKey
	URL    string
	Client *http.Client
	mu     sync.Mutex
}

// Errors of the index.
var (
	ErrNoKey     = errors.New("this version of Rogue has no key to check skills with, so it does not download any")
	ErrSignature = errors.New("the signature of the skills index is wrong, so nothing was changed")
	ErrOld       = errors.New("the skills index is older than the one Rogue saw before, so nothing was changed")
)

func (s *Store) file(name string) string { return filepath.Join(s.Dir, filepath.FromSlash(name)) }

func (s *Store) read() (st state, err error) {
	b, err := os.ReadFile(s.file("installed.json"))
	if errors.Is(err, os.ErrNotExist) {
		return state{Have: map[string]Installed{}}, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &st)
	}
	if st.Have == nil {
		st.Have = map[string]Installed{}
	}
	return st, err
}

func (s *Store) write(st state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return s.save("installed.json", b)
}

func (s *Store) save(name string, b []byte) error {
	to := s.file(name)
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(to+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(to+".new", to)
}

// known reads the saved index, after checking it again.
func (s *Store) known() (index, error) {
	b, err := os.ReadFile(s.file("index.json"))
	if errors.Is(err, os.ErrNotExist) {
		return index{}, nil
	}
	sig, err2 := os.ReadFile(s.file("index.json.sig"))
	if err := errors.Join(err, err2); err != nil {
		return index{}, err
	}
	return s.check(b, sig)
}

// check verifies the signature before it looks at anything else.
func (s *Store) check(b, sig []byte) (x index, err error) {
	if len(s.Keys) == 0 {
		return x, ErrNoKey
	}
	// The file also names a key. Nobody signed that name, so it is not used.
	var signed struct {
		Sig []byte `json:"sig"`
	}
	if json.Unmarshal(sig, &signed) != nil || len(signed.Sig) != ed25519.SignatureSize {
		return x, ErrSignature
	}
	if !slices.ContainsFunc(s.Keys, func(k ed25519.PublicKey) bool { return ed25519.Verify(k, b, signed.Sig) }) {
		return x, ErrSignature
	}
	if err := json.Unmarshal(b, &x); err != nil || x.Format != 1 || x.Released.IsZero() {
		return index{}, errors.New("this version of Rogue cannot read the skills index. Update Rogue")
	}
	names := map[string]bool{}
	for _, p := range x.Plugins {
		if err := p.check(); err != nil {
			return index{}, fmt.Errorf("the skills index is wrong about %q: %w", p.ID, err)
		}
		for _, n := range append([]Skill{{Name: "plugin " + p.ID}}, p.Skills...) {
			if names[n.Name] {
				return index{}, fmt.Errorf("the skills index has %q twice", n.Name)
			}
			names[n.Name] = true
		}
	}
	return x, nil
}

var (
	goodName    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	goodVersion = regexp.MustCompile(`^[0-9A-Za-z]+([.+-][0-9A-Za-z]+)*$`)
	goodPath    = regexp.MustCompile(`^skills/[a-z0-9]+(-[a-z0-9]+)*(/[A-Za-z0-9_][A-Za-z0-9._-]*)+\.md$`)
)

// risks are in order.
var risks = []string{Passive, Active, Intrusive}

func (p Plugin) check() error {
	base, err := url.Parse(p.BaseURL)
	switch {
	case !goodName.MatchString(p.ID), !goodVersion.MatchString(p.Version):
		return errors.New("its name or version")
	case !slices.Contains(risks, p.Risk):
		return errors.New("its risk")
	case len(p.Files) == 0 || len(p.Files) > mostFiles || len(p.Skills) == 0:
		return errors.New("the number of files")
	case err != nil, base.Scheme != "https", base.Host == "", base.User != nil, strings.ContainsAny(p.BaseURL, "?#"):
		return errors.New("its address")
	}
	for _, f := range p.Files {
		if !goodPath.MatchString(f.Path) || !filepath.IsLocal(f.Path) {
			return fmt.Errorf("the file %q", f.Path)
		}
		if sum, err := hex.DecodeString(f.SHA256); err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("the checksum of %q", f.Path)
		}
		if f.Size <= 0 || f.Size > mostFile {
			return fmt.Errorf("the size of %q", f.Path)
		}
	}
	for _, k := range p.Skills {
		if !goodName.MatchString(k.Name) || !slices.ContainsFunc(p.Files, func(f File) bool { return f.Path == guide(k.Name) }) {
			return fmt.Errorf("the skill %q", k.Name)
		}
		// Only the risk of the plugin decides what starts switched off.
		if r := slices.Index(risks, k.Risk); r < 0 || r > slices.Index(risks, p.Risk) {
			return fmt.Errorf("the risk of the skill %q", k.Name)
		}
	}
	return nil
}

func guide(name string) string { return "skills/" + name + "/SKILL.md" }

// fits reports whether the plugin installs by itself.
func (p Plugin) fits(tools, servers []string) bool {
	return p.ForEveryone && p.Risk == Passive ||
		slices.ContainsFunc(p.Tools, func(t Tool) bool { return slices.Contains(tools, t.ID) || slices.Contains(tools, t.Bin) }) ||
		slices.ContainsFunc(p.Servers, func(s string) bool { return slices.Contains(servers, s) })
}

func (s *Store) fetch(ctx context.Context, from string, most int64) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "rogue")
	res, err := s.Client.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return nil, fmt.Errorf("the skills could not be downloaded: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the skills could not be downloaded: %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	if err == nil && int64(len(b)) > most {
		err = errors.New("the download is larger than it may be")
	}
	return b, err
}

// Update gets the newest index, then newer versions of what is installed, and
// what fits the tools that were found and the MCP servers that were added. What is switched off stays off.
func (s *Store) Update(ctx context.Context, tools []string, servers ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Keys) == 0 {
		return ErrNoKey
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	b, err := s.fetch(ctx, s.URL, mostIndex)
	if err != nil {
		return err
	}
	sig, err := s.fetch(ctx, s.URL+".sig", 1024)
	if err != nil {
		return err
	}
	x, err := s.check(b, sig)
	if err != nil {
		return err
	}
	st, err := s.read()
	if err != nil {
		return err
	}
	if x.Released.Before(st.Released) {
		return ErrOld
	}
	st.Released, st.Checked = x.Released, time.Now().UTC()
	// The state goes first: after a crash in between, the old index is refused
	// rather than trusted.
	if err := errors.Join(s.write(st), s.save("index.json.sig", sig), s.save("index.json", b)); err != nil {
		return err
	}
	return s.fit(ctx, x, st, tools, servers)
}

// Fit installs what belongs to these tools and MCP servers, from the saved index.
func (s *Store) Fit(ctx context.Context, tools []string, servers ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.known()
	if err != nil {
		return err
	}
	st, err := s.read()
	if err != nil {
		return err
	}
	return s.fit(ctx, x, st, tools, servers)
}

func (s *Store) fit(ctx context.Context, x index, st state, tools, servers []string) error {
	var errs []error
	for _, p := range x.Plugins {
		have, ok := st.Have[p.ID]
		wanted := ok || p.fits(tools, servers)
		if !wanted || ok && have.Version == p.Version {
			continue
		}
		if err := s.install(ctx, &st, p); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.ID, err))
		}
	}
	return errors.Join(errs...)
}

// Install gets one plugin that the operator asked for.
func (s *Store) Install(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, err := s.known()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(x.Plugins, func(p Plugin) bool { return p.ID == id })
	if i < 0 {
		return fmt.Errorf("there is no skill %q", id)
	}
	st, err := s.read()
	if err != nil {
		return err
	}
	return s.install(ctx, &st, x.Plugins[i])
}

func (s *Store) install(ctx context.Context, st *state, p Plugin) error {
	for _, f := range p.Files {
		b, err := s.fetch(ctx, strings.TrimSuffix(p.BaseURL, "/")+"/"+f.Path, f.Size)
		if err != nil {
			return err
		}
		if err := f.matches(b); err != nil {
			return err
		}
		if err := s.save(p.place(f.Path), b); err != nil {
			return err
		}
	}
	old, had := st.Have[p.ID]
	on := p.Risk != Intrusive
	if had {
		// A plugin that became intrusive starts off again.
		on = old.On && (p.Risk != Intrusive || old.Risk == Intrusive)
	}
	st.Have[p.ID] = Installed{p, on}
	if err := s.write(*st); err != nil {
		return err
	}
	if had && old.Version != p.Version {
		return os.RemoveAll(s.file("files/" + old.ID + "/" + old.Version))
	}
	return nil
}

func (p Plugin) place(name string) string { return path.Join("files", p.ID, p.Version, name) }

func (f File) matches(b []byte) error {
	if sum := sha256.Sum256(b); !strings.EqualFold(hex.EncodeToString(sum[:]), f.SHA256) {
		return fmt.Errorf("%s is not the file that was signed, so it was not used", f.Path)
	}
	return nil
}

// Switch turns an installed plugin on or off.
func (s *Store) Switch(id string, on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read()
	if err != nil {
		return err
	}
	p, ok := st.Have[id]
	if !ok {
		return fmt.Errorf("%q is not installed", id)
	}
	p.On = on
	st.Have[id] = p
	return s.write(st)
}

// Listed is a plugin as the settings show it.
type Listed struct {
	Plugin
	Have, On bool
	Newer    string // the version that u would install, if there is a newer one
}

// All lists every plugin, installed ones first, and when the index was checked.
func (s *Store) All() (out []Listed, checked time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read()
	if err != nil {
		return nil, checked, err
	}
	for _, p := range st.Have {
		out = append(out, Listed{Plugin: p.Plugin, Have: true, On: p.On})
	}
	x, err := s.known()
	for _, p := range x.Plugins {
		if i := slices.IndexFunc(out, func(l Listed) bool { return l.ID == p.ID }); i < 0 {
			out = append(out, Listed{Plugin: p})
		} else if out[i].Version != p.Version {
			out[i].Newer = p.Version
		}
	}
	slices.SortFunc(out, func(a, b Listed) int {
		if a.Have != b.Have {
			if a.Have {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, st.Checked, err
}

// List has a line for each guide that is switched on, for the agent.
func (s *Store) List() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read()
	if err != nil {
		return ""
	}
	var lines []string
	for _, p := range st.Have {
		for _, k := range p.Skills {
			if p.On {
				lines = append(lines, "- "+k.Name+": "+strings.Join(strings.Fields(k.Description), " ")+"\n")
			}
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

// Read gives the text of a guide that is switched on, or of a file it names, such
// as "nmap-triage/references/ports.md". It checks the file again each time.
func (s *Store) Read(name string) (string, error) {
	return s.text(name, false)
}

// Look is Read for the operator, who may also look at one that is off.
func (s *Store) Look(name string) (string, error) { return s.text(name, true) }

func (s *Store) text(name string, off bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.read()
	if err != nil {
		return "", err
	}
	file := "skills/" + name
	if !strings.Contains(name, "/") {
		file = guide(name)
	}
	for _, p := range st.Have {
		i := slices.IndexFunc(p.Files, func(f File) bool { return f.Path == file })
		if i < 0 || !p.On && !off {
			continue
		}
		b, err := os.ReadFile(s.file(p.place(file)))
		if err != nil {
			return "", errors.New("its file is missing. Update the skills in Settings")
		}
		if err := p.Files[i].matches(b); err != nil {
			return "", err
		}
		return plain(b), nil
	}
	return "", fmt.Errorf("there is no skill %q that is switched on", strings.TrimSuffix(name, "/SKILL.md"))
}

// plain drops the header of a guide and keeps it to a readable size.
func plain(b []byte) string {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	if rest, ok := bytes.CutPrefix(b, []byte("---\n")); ok {
		if _, body, ok := bytes.Cut(rest, []byte("\n---\n")); ok {
			b = body
		}
	}
	text := strings.ToValidUTF8(string(b), "?")
	if len(text) > mostRead {
		text = strings.ToValidUTF8(text[:mostRead], "") + "\n[the rest is left out]\n"
	}
	return strings.TrimSpace(text) + "\n"
}
