package skills

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	s.files[at] = text
	sum := sha256.Sum256([]byte(text))
	s.x.Plugins = append(s.x.Plugins, Plugin{ID: id, Version: version, Risk: risk, Tools: tools, Skills: []Skill{{name, "Use when you need " + id}},
		Files: []File{{Path: name + "/SKILL.md", SHA256: hex.EncodeToString(sum[:]), URL: s.Server.URL + at}}})
}

func (s *site) sign() {
	b, _ := json.Marshal(s.x)
	s.files["/index.json"] = string(b)
	s.files["/index.json.sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, b)) + "\n"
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
	s.files["/index.json"], s.files["/index.json.sig"] = good, "nothing"
	if err := st.Update(t.Context(), nil); !errors.Is(err, ErrSignature) {
		t.Error("a broken signature:", err)
	}
	s.files["/index.json.sig"] = sig
	s.x.Released = s.x.Released.Add(-time.Second)
	s.sign()
	if err := st.Update(t.Context(), nil); !errors.Is(err, ErrOld) {
		t.Error("an older index:", err)
	}
	s.x.Released = s.x.Released.Add(time.Hour)
	s.sign()
	s.files["/nmap/1.0.0"] = "do something bad"
	if err := st.Update(t.Context(), []string{"nmap"}); err == nil || strings.Contains(st.List(), "nmap") {
		t.Error("a file that nobody signed was installed:", err)
	}
	if err := os.WriteFile(filepath.Join(st.Dir, "files", "core", "1.0.0", "core-guide", "SKILL.md"), []byte("changed"), 0o600); err != nil {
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
		"a way out":      func(p *Plugin) { p.Files[0].Path = "a/../../../x.md" },
		"a full path":    func(p *Plugin) { p.Files[0].Path = "/etc/x.md" },
		"a script":       func(p *Plugin) { p.Files = append(p.Files, File{Path: "nmap-guide/run.sh"}) },
		"a hidden file":  func(p *Plugin) { p.Files[0].Path = "nmap-guide/.x.md" },
		"plain http":     func(p *Plugin) { p.Files[0].URL = "http://example.com/x" },
		"a strange name": func(p *Plugin) { p.ID = "../x" },
		"a version":      func(p *Plugin) { p.Version = ".." },
		"no risk":        func(p *Plugin) { p.Risk = "" },
		"no guide":       func(p *Plugin) { p.Skills[0].Name = "other" },
		"a taken name":   func(p *Plugin) { p.ID = "core" },
	} {
		s, st := newSite(t)
		change(&s.x.Plugins[0])
		s.sign()
		if err := st.Update(t.Context(), []string{"nmap"}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
