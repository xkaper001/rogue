package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/export"
	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/lab"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/skills"
)

// App is Rogue before a workspace is open.
type App struct {
	SkillStore *skills.Store // in place of the usual one, for tests
	store      *skills.Store

	Options engine.Options
	// PasswordFree reports whether sudo needs no password here.
	PasswordFree func() bool
	// Reach finds a way to a tools host. Tests use their own.
	Reach func(hosts.Host) (HostLink, error)
	// SSHNames and SSHUser read the operator's SSH settings.
	SSHNames func() []string
	SSHUser  func(ctx context.Context, name string) string
	// Docker runs the program docker on this computer. Tests use their own.
	Docker lab.Docker
	// Program finds the runner for a kind of processor.
	Program func(arch string) (hosts.Program, error)
	// Connect and ModelList reach an AI service. Tests use their own.
	Connect   func(AI) (agent.Model, error)
	ModelList func(context.Context, AI) ([]AIModel, error)

	// Dial connects to an MCP server. Tests use their own.
	Dial func(context.Context, mcp.Server) (engine.Session, error)

	files sync.Mutex // held while a file in the home folder changes
	holds sync.Mutex // held while Rogue looks who holds a Burp, so that two looks do not see each other
}

const (
	privateDir  = 0o700
	privateFile = 0o600
)

// home is the folder for files that belong to no workspace.
func home() (string, error) {
	if dir := os.Getenv("ROGUE_HOME"); dir != "" {
		return filepath.Abs(dir)
	}
	dir, err := os.UserHomeDir()
	return filepath.Join(dir, ".rogue"), err
}

func workspaces() (string, error) {
	if dir := os.Getenv("ROGUE_WORKSPACES"); dir != "" {
		return filepath.Abs(dir)
	}
	dir, err := os.UserHomeDir()
	return filepath.Join(dir, "Rogue", "Workspaces"), err
}

var goodName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Folder finds a workspace by its name, or by a path with a slash in it.
func Folder(name string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		if rest, ok := strings.CutPrefix(name, "~/"); ok {
			dir, err := os.UserHomeDir()
			return filepath.Join(dir, rest), err
		}
		return filepath.Abs(name)
	}
	if !goodName.MatchString(name) {
		return "", errors.New("a workspace name has only letters, digits, dots, - and _")
	}
	dir, err := workspaces()
	return filepath.Join(dir, name), err
}

// readFile reads a JSON file from the home folder. A missing one changes
// nothing.
func readFile(name string, v any) error {
	dir, err := home()
	if err != nil {
		return err
	}
	return readAt(filepath.Join(dir, name), v)
}

func readAt(name string, v any) error {
	b, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeFile replaces a JSON file in the home folder in one step, so a crash
// never leaves half of it.
func writeFile(name string, v any) error {
	dir, err := home()
	if err != nil {
		return err
	}
	return writeAt(filepath.Join(dir, name), v)
}

func writeAt(name string, v any) error {
	if err := os.MkdirAll(filepath.Dir(name), privateDir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), ".new-*") // mode 600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

const (
	recentFile   = "recent.json"
	settingsFile = "settings.json"
)

// recent is what Home knows about a workspace without opening it.
type recent struct {
	Folder   string    `json:"folder"`
	Used     time.Time `json:"used"`
	Review   int       `json:"to_review,omitempty"`
	Archived bool      `json:"archived,omitempty"`
	VPN      string    `json:"vpn,omitempty"`     // tells whether two workspaces use the same profile
	Servers  []string  `json:"servers,omitempty"` // the MCP servers that are on
}

// Listed is a line on Home: a workspace, or one that is not finished yet.
type Listed struct {
	Name, Folder string
	Used         time.Time
	Review       int
	Draft        string // its ID, if it is a draft
	Archived     bool
}

// List returns the drafts and workspaces, newest first.
func (a *App) List() ([]Listed, error) {
	a.files.Lock()
	defer a.files.Unlock()
	var known []recent
	if err := readFile(recentFile, &known); err != nil {
		return nil, err
	}
	var out []Listed
	add := func(r recent) {
		info, err := os.Stat(filepath.Join(r.Folder, ".rogue", "workspace.json"))
		if err != nil || slices.ContainsFunc(out, func(l Listed) bool { return l.Folder == r.Folder }) {
			return
		}
		if r.Used.IsZero() {
			r.Used = info.ModTime()
		}
		out = append(out, Listed{Name: filepath.Base(r.Folder), Folder: r.Folder, Used: r.Used, Review: r.Review, Archived: r.Archived})
	}
	for _, r := range known {
		add(r)
	}
	dir, err := workspaces()
	if err != nil {
		return nil, err
	}
	found, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, f := range found {
		add(recent{Folder: filepath.Join(dir, f.Name())})
	}
	drafts, err := listDrafts()
	if err != nil {
		return nil, err
	}
	for _, d := range drafts {
		name := d.Name
		if name == "" {
			name = "New workspace"
		}
		out = append(out, Listed{Name: name, Used: d.Saved, Draft: d.ID})
	}
	slices.SortStableFunc(out, func(x, y Listed) int { return y.Used.Compare(x.Used) })
	return out, nil
}

func (a *App) remember(folder string, change func(*recent)) error {
	a.files.Lock()
	defer a.files.Unlock()
	var known []recent
	if err := readFile(recentFile, &known); err != nil {
		return err
	}
	i := slices.IndexFunc(known, func(r recent) bool { return r.Folder == folder })
	if i < 0 {
		i, known = len(known), append(known, recent{Folder: folder})
	}
	change(&known[i])
	return writeFile(recentFile, known)
}

// Archive hides a workspace on Home, or shows it again. It moves and deletes
// nothing.
func (a *App) Archive(folder string, hide bool) error {
	return a.remember(folder, func(r *recent) {
		r.Archived = hide
		if r.Used.IsZero() {
			r.Used = time.Now()
		}
	})
}

type settings struct {
	Theme string `json:"theme,omitempty"`
	Away  int    `json:"away_minutes,omitempty"` // 0 for the usual time, -1 to let tools finish

	Style     string `json:"answers,omitempty"`
	Aliases   bool   `json:"aliases,omitempty"`
	ShareAlso bool   `json:"share_without_asking,omitempty"`

	Mode  string `json:"mode,omitempty"`  // that new workspaces open in
	Setup string `json:"setup,omitempty"` // how far the first launch is
}

// Theme is the name of the chosen theme, or "".
func (a *App) Theme() string {
	var s settings
	_ = readFile(settingsFile, &s) // colours are not worth an error
	return s.Theme
}

// StartMode is the mode that new workspaces open in.
func (a *App) StartMode() string {
	var s settings
	if _ = readFile(settingsFile, &s); modes[s.Mode] == "" {
		return Direct
	}
	return s.Mode
}

// Steps of the first launch that are not a question.
const (
	SetupNew  = "new"
	SetupDone = "done"
)

// Setup is the step of the first launch to go on with, or "" if there is nothing
// to set up. Somebody who used Rogue before never sees it.
func (a *App) Setup() (string, error) {
	var s settings
	if err := readFile(settingsFile, &s); err != nil {
		return "", err
	}
	switch s.Setup {
	case SetupDone:
		return "", nil
	case "":
	default:
		return s.Setup, nil
	}
	list, err1 := a.List()
	hosts, err2 := a.Hosts()
	ais, err3 := a.AIs()
	if err := errors.Join(err1, err2, err3); err != nil || len(list)+len(hosts)+len(ais) > 0 {
		return "", err
	}
	return SetupNew, nil
}

// SetSetup saves how far the first launch is.
func (a *App) SetSetup(step string) error {
	return a.set(func(s *settings) { s.Setup = step })
}

// SetStartMode saves it.
func (a *App) SetStartMode(mode string) error {
	if modes[mode] == "" {
		return errors.New("there is no mode " + mode)
	}
	return a.set(func(s *settings) { s.Mode = mode })
}

// SetTheme saves the chosen theme.
func (a *App) SetTheme(name string) error {
	return a.set(func(s *settings) { s.Theme = name })
}

func (a *App) set(change func(*settings)) error {
	a.files.Lock()
	defer a.files.Unlock()
	var s settings
	if err := readFile(settingsFile, &s); err != nil {
		return err
	}
	change(&s)
	return writeFile(settingsFile, s)
}

// Open opens a workspace by name or path.
func (a *App) Open(ctx context.Context, name string) (*Workspace, error) {
	dir, err := Folder(name)
	if err != nil {
		return nil, err
	}
	w := newWorkspace(a)
	opts := a.WithHosts(a.Options, w.terminal.Load)
	opts.Events = w.event
	launch := opts.Launch
	opts.Launch = func(ctx context.Context) (engine.Runner, error) {
		if !w.terminal.Load() {
			return nil, errors.New("the part that starts tools has stopped. Run the action again to start it")
		}
		return launch(ctx)
	}
	if w.e, err = engine.Open(ctx, dir, opts); err != nil {
		if errors.Is(err, casefile.ErrNotWorkspace) {
			err = errors.New("there is no workspace at " + dir)
		}
		return nil, err
	}
	w.folder = dir
	if err := errors.Join(sweep(internalFolder(dir)), export.Sweep(filepath.Join(dir, "exports"))); err != nil {
		return w, err
	}
	if err := w.hire(ctx); err != nil {
		return w, err // the caller closes it
	}
	return w, a.remember(dir, func(r *recent) { r.Used, r.Archived = time.Now(), false })
}

// FolderPath reads the path of a folder as someone types it or drops it on the
// terminal. A name without a slash is a workspace.
func FolderPath(s string) (string, error) {
	p, err := path(s)
	if err != nil {
		return "", errors.New("type the path of a folder")
	}
	return Folder(p)
}
