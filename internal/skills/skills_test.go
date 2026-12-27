package skills

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// site is a made-up skills website with its own key.
type site struct {
	*httptest.Server
	key   ed25519.PrivateKey
	files map[string]string
	x     index
}

func newSite(t *testing.T) (*site, *Store) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &site{key: key, files: map[string]string{}, x: index{Format: 1, Released: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text, ok := s.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(text))
	}))
	t.Cleanup(s.Close)
	s.add("nmap", "1.0.0", Active, "nmap")
	s.add("core", "1.0.0", Passive)
	s.x.Plugins[1].ForEveryone = true
	s.add("sqlmap", "1.0.0", Intrusive, "sqlmap")
	s.add("reporting", "1.0.0", Passive)
	s.sign()
	return s, &Store{Dir: t.TempDir(), Keys: []ed25519.PublicKey{public}, URL: s.Server.URL + "/index.json", Client: s.Client()}
}

func (s *site) add(id, version, risk string, tools ...string) {
	name := id + "-guide"
	text := "---\nname: " + name + "\n---\n# " + id + " " + version + "\n"
	at := "/" + id + "/" + version
	s.files[at+"/skills/"+name+"/SKILL.md"] = text
	var on []Tool
	for _, t := range tools {
		on = append(on, Tool{ID: t, Bin: t})
	}
	sum := sha256.Sum256([]byte(text))
	s.x.Plugins = append(s.x.Plugins, Plugin{ID: id, Version: version, Risk: risk, Tools: on, BaseURL: s.Server.URL + at, Skills: []Skill{{name, "Use when you need " + id, risk}},
		Files: []File{{Path: "skills/" + name + "/SKILL.md", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(text))}}})
}

func signature(key ed25519.PrivateKey, b []byte) string {
	return `{"keyId":"0123456789abcdef","sig":"` + base64.StdEncoding.EncodeToString(ed25519.Sign(key, b)) + "\"}\n"
}

func (s *site) sign() {
	b, _ := json.Marshal(s.x)
	s.files["/index.json"] = string(b)
	s.files["/index.json.sig"] = signature(s.key, b)
}

func TestSkillsInstallForTheToolsThatAreThere(t *testing.T) {
	s, st := newSite(t)
	if err := st.Update(t.Context(), []string{"nmap", "sqlmap"}); err != nil {
		t.Fatal(err)
	}
	if got := st.List(); got != "- core-guide: Use when you need core\n- nmap-guide: Use when you need nmap\n" {
		t.Errorf("%s", got)
	}
	if text, err := st.Read("nmap-guide"); err != nil || text != "# nmap 1.0.0\n" {
		t.Errorf("%q %v", text, err)
	}
	for _, name := range []string{"sqlmap-guide", "reporting-guide", "../installed.json", "nmap-guide/../../x", ""} { // off, not installed, not a guide
		if text, err := st.Read(name); err == nil {
			t.Errorf("%q gave %q", name, text)
		}
	}
	if _, err := st.Look("sqlmap-guide"); err != nil {
		t.Error(err)
	}
	if err := errors.Join(st.Switch("sqlmap", true), st.Switch("nmap", false), st.Install(t.Context(), "reporting")); err != nil {
		t.Fatal(err)
	}
	s.Close() // offline
	if st.Update(t.Context(), nil) == nil {
		t.Error("an update without a network worked")
	}
	if got := st.List(); !strings.Contains(got, "sqlmap") || !strings.Contains(got, "reporting") || strings.Contains(got, "nmap-") {
		t.Errorf("%s", got)
	}
}

func TestSkillsForAServerInstallWhenItIsAdded(t *testing.T) {
	s, st := newSite(t)
	for _, x := range [][2]string{{"burp-web", Active}, {"burp-notes", Passive}, {"burp-loud", Intrusive}} {
		s.add(x[0], "1.0.0", x[1])
		s.x.Plugins[len(s.x.Plugins)-1].Servers = []string{"burp"}
	}
	s.sign()
	if err := st.Update(t.Context(), []string{"burp"}, "ghidra"); err != nil {
		t.Fatal(err)
	}
	if got := st.List(); strings.Contains(got, "burp") {
		t.Errorf("a tool called burp or another server brought it: %s", got)
	}
	if err := st.Fit(t.Context(), nil, "burp"); err != nil {
		t.Fatal(err)
	}
	if got := st.List(); !strings.Contains(got, "burp-web") || !strings.Contains(got, "burp-notes") || strings.Contains(got, "burp-loud") {
		t.Errorf("%s", got)
	}
	if _, err := st.Look("burp-loud-guide"); err != nil {
		t.Errorf("the intrusive one is not there to switch on: %v", err)
	}

	// Another file than the signed one is refused, as always.
	s, st = newSite(t)
	s.add("burp-web", "1.0.0", Active)
	s.x.Plugins[len(s.x.Plugins)-1].Servers = []string{"burp"}
	s.sign()
	s.files["/burp-web/1.0.0/skills/burp-web-guide/SKILL.md"] = strings.Repeat("x", 40)
	if err := st.Update(t.Context(), nil, "burp"); err == nil || strings.Contains(st.List(), "burp") {
		t.Errorf("%v: %s", err, st.List())
	}
}

func TestSkillUpdates(t *testing.T) {
	s, st := newSite(t)
	if err := errors.Join(st.Update(t.Context(), []string{"nmap"}), st.Switch("core", false)); err != nil {
		t.Fatal(err)
	}
	s.x.Plugins, s.x.Released = nil, s.x.Released.Add(time.Hour)
	s.add("nmap", "1.1.0", Intrusive, "nmap") // it became intrusive
	s.add("core", "1.1.0", Passive)
	s.sign()
	if err := st.Update(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	all, _, err := st.All()
	if err != nil || len(all) != 2 || all[0].On || all[1].On || all[1].Version != "1.1.0" {
		t.Errorf("%+v %v", all, err)
	}
	if _, err := os.Stat(filepath.Join(st.Dir, "files", "nmap", "1.0.0")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the old version is still there")
	}
}

func TestSkillsNobodySigned(t *testing.T) {
	s, st := newSite(t)
	if err := st.Update(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	good, sig := s.files["/index.json"], s.files["/index.json.sig"]

	s.files["/index.json"] = strings.Replace(good, "Use when", "Run when", 1)
	if err := st.Update(t.Context(), nil); !errors.Is(err, ErrSignature) {
		t.Error("a changed index:", err)
	}
	s.files["/index.json"] = good
	for _, bad := range []string{"", "nothing", "{}", `{"sig":""}`, `{"sig":"bm90aGluZw=="}`, strings.Replace(sig, `"sig"`, `"gis"`, 1)} {
		s.files["/index.json.sig"] = bad
		if err := st.Update(t.Context(), nil); !errors.Is(err, ErrSignature) {
			t.Errorf("the signature %q: %v", bad, err)
		}
	}
	s.files["/index.json.sig"] = sig
	s.x.Released = s.x.Released.Add(-time.Second)
	s.sign()
	if err := st.Update(t.Context(), nil); !errors.Is(err, ErrOld) {
		t.Error("an older index:", err)
	}
	s.x.Released = s.x.Released.Add(time.Hour)
	s.sign()
	s.files["/nmap/1.0.0/skills/nmap-guide/SKILL.md"] = "do something bad"
	if err := st.Update(t.Context(), []string{"nmap"}); err == nil || strings.Contains(st.List(), "nmap") {
		t.Error("a file that nobody signed was installed:", err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, "files", "core", "1.0.0", "skills", "core-guide", "SKILL.md"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read("core-guide"); err == nil {
		t.Error("a file that was changed later was read")
	}
	if err := (&Store{Dir: t.TempDir()}).Update(t.Context(), nil); !errors.Is(err, ErrNoKey) {
		t.Error(err)
	}
}

func TestSignedNonsenseIsRefused(t *testing.T) {
	for name, change := range map[string]func(*Plugin){
		"a way out":   func(p *Plugin) { p.Files[0].Path = "skills/a/../../../x.md" },
		"a full path": func(p *Plugin) { p.Files[0].Path = "/etc/x.md" },
		"a script": func(p *Plugin) {
			p.Files = append(p.Files, File{Path: "skills/nmap-guide/run.sh", SHA256: p.Files[0].SHA256, Size: 9})
		},
		"a hidden file":          func(p *Plugin) { p.Files[0].Path = "skills/nmap-guide/.x.md" },
		"plain http":             func(p *Plugin) { p.BaseURL = "http://example.com/x" },
		"a password":             func(p *Plugin) { p.BaseURL = "https://me:x@example.com/x" },
		"a question":             func(p *Plugin) { p.BaseURL += "?x=" },
		"no address":             func(p *Plugin) { p.BaseURL = "" },
		"no size":                func(p *Plugin) { p.Files[0].Size = 0 },
		"a huge file":            func(p *Plugin) { p.Files[0].Size = mostFile + 1 },
		"another folder":         func(p *Plugin) { p.Files[0].Path = "nmap-guide/SKILL.md" },
		"a hidden risk":          func(p *Plugin) { p.Skills[0].Risk = Intrusive },
		"a guide without a risk": func(p *Plugin) { p.Skills[0].Risk = "" },
		"a strange name":         func(p *Plugin) { p.ID = "../x" },
		"a version":              func(p *Plugin) { p.Version = ".." },
		"no risk":                func(p *Plugin) { p.Risk = "" },
		"no guide":               func(p *Plugin) { p.Skills[0].Name = "other" },
		"a taken name":           func(p *Plugin) { p.ID = "core" },
	} {
		s, st := newSite(t)
		change(&s.x.Plugins[0])
		s.sign()
		if err := st.Update(t.Context(), []string{"nmap"}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// The index as the skills repo writes it, with the fields that Rogue ignores.
func TestTheRealFormat(t *testing.T) {
	s, st := newSite(t)
	text := "---\nname: scan-plan\n---\nPlan first.\n"
	sum := sha256.Sum256([]byte(text))
	s.files["/plugins/scan@0.1.0/skills/scan-plan/SKILL.md"] = text
	b := `{"schema":1,"generated":"2026-12-22T15:17:28.624Z","marketplace":"rogue","repo":"someone/skills","site":"https://skills.example.com","plugins":[
{"name":"scan","displayName":"Scan","version":"0.1.0","description":"Plan scans.","category":"network","kind":"tool","autoInstall":false,"risk":"active",
"tools":[{"id":"scanner","bin":"scan","versions":">=7.80"}],"minRogue":">=0.2.0","license":"Apache-2.0","mcp":["scan"],"ref":"scan@0.1.0","baseUrl":"` + s.Server.URL + `/plugins/scan%400.1.0",
"skills":[{"name":"scan-plan","description":"Use when a scan is needed.","risk":"passive","tools":["scanner"]}],
"files":[{"path":"skills/scan-plan/SKILL.md","sha256":"` + hex.EncodeToString(sum[:]) + `","size":` + strconv.Itoa(len(text)) + `}]}],"renames":{}}`
	s.files["/index.json"], s.files["/index.json.sig"] = b, signature(s.key, []byte(b))
	if err := st.Update(t.Context(), []string{"scan"}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Read("scan-plan"); err != nil || got != "Plan first.\n" {
		t.Errorf("%q %v", got, err)
	}
	all, _, err := st.All()
	if err != nil || len(all) != 1 || !all[0].On || all[0].Title != "Scan" || all[0].Description != "Plan scans." || all[0].Skills[0].Risk != Passive {
		t.Errorf("%+v %v", all, err)
	}
}

// Only passive guides may install for everyone.
func TestNothingRiskyInstallsForEveryone(t *testing.T) {
	s, st := newSite(t)
	s.x.Plugins[0].ForEveryone, s.x.Plugins[2].ForEveryone = true, true
	s.sign()
	if err := st.Update(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if got := st.List(); got != "- core-guide: Use when you need core\n" {
		t.Error(got)
	}
}

// A typing mistake in a key would only show as a wrong signature much later. The
// website names its key by the start of this checksum.
func TestTheBuiltInKey(t *testing.T) {
	keys := Trusted()
	if len(keys) != 1 || len(keys) != len(trusted) {
		t.Fatalf("%d of %d keys can be used", len(keys), len(trusted))
	}
	der, err := x509.MarshalPKIXPublicKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(der); hex.EncodeToString(sum[:8]) != "a401737773719519" {
		t.Errorf("the key is %x", sum[:8])
	}
}
