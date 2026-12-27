package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/casefile"
)

// scans imports a scan with port 80, and a later one with 8080 instead.
func (s *shell) scans() {
	s.t.Helper()
	later := strings.NewReplacer(`portid="80"`, `portid="8080"`, `time="1"`, `time="90000"`, "Apache", "Tomcat").Replace(scan)
	for _, x := range []string{scan, later} {
		file := filepath.Join(s.t.TempDir(), "x.xml")
		if err := os.WriteFile(file, []byte(x), 0o600); err != nil {
			s.t.Fatal(err)
		}
		s.must(nil, "import", "acme", file)
	}
}

func TestExportCommand(t *testing.T) {
	s := newShell(t)
	s.workspace()
	s.scans()
	out, errs := s.must(nil, "export", "acme")
	path := strings.TrimSpace(out)
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 || filepath.Base(path) != "acme-everything.zip" {
		t.Errorf("%q %v", path, err)
	}
	has(t, errs, "NOT ENFORCED", "SHA-256 ", "Passwords and keys are hidden", "Left out: the report, because nobody has saved a version of it.")
	out, _ = s.must(nil, "export", "acme", "--as", "findings-json", "--aliases", "--json")
	var got struct {
		File    string `json:"file"`
		Hidden  bool   `json:"passwords_and_keys_hidden"`
		Aliases bool   `json:"names_replaced"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || !got.Hidden || !got.Aliases || filepath.Base(got.File) != "acme-findings.json" {
		t.Errorf("%s %v", out, err)
	}

	if _, _, err := s.rogue(nil, "export", "acme", "--as", "pdf"); !errors.Is(err, link.ErrNoReport) {
		t.Error(err)
	}
	if _, _, err := s.rogue(nil, "export", "acme", "--as", "word"); err == nil {
		t.Error("that is not a format")
	}
	// Passwords go out only after a yes, and nobody answers without a terminal.
	if _, _, err := s.rogue(nil, "export", "acme", "--with-passwords"); !errors.Is(err, errNobody) {
		t.Error(err)
	}
	if _, _, err := s.rogue([]string{""}, "export", "acme", "--with-passwords"); err == nil {
		t.Error("an empty answer was a yes")
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 2 {
		t.Errorf("%v %v", files, err)
	}
	_, errs = s.must([]string{"y"}, "export", "acme", "--with-passwords")
	has(t, errs, link.ExportWarning, "NOT hidden")
}

func TestGraphAndChangesCommands(t *testing.T) {
	s := newShell(t)
	s.workspace()
	_, errs := s.must(nil, "graph", "acme")
	has(t, errs, "Nothing is connected yet.", "NOT ENFORCED")
	_, errs = s.must(nil, "changes", "acme")
	has(t, errs, "no two scans of one host")
	out, _ := s.must(nil, "changes", "acme", "--json")
	has(t, out, `"hosts": []`)

	s.scans()
	out, _ = s.must(nil, "graph", "acme")
	has(t, out, "10.0.0.5 offers 80/tcp http (", "E-001)", "8080/tcp")
	out, _ = s.must(nil, "graph", "acme", "--json")
	has(t, out, `"items"`, `"does": "offers"`, `"evidence": "E-001"`)
	out, _ = s.must(nil, "changes", "acme")
	has(t, out, "10.0.0.5, E-002 after E-001", "new        8080/tcp", "not seen   80/tcp", link.WhyMissing)
	if strings.Contains(out, "closed 80") {
		t.Error(out)
	}
	out, _ = s.must(nil, "changes", "acme", "--json")
	var got struct {
		Hosts []struct {
			Host  string `json:"host"`
			Ports []struct{ Port, Change string }
		} `json:"hosts"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got.Hosts) != 1 || len(got.Hosts[0].Ports) != 2 {
		t.Errorf("%s %v", out, err)
	}
	for _, p := range got.Hosts[0].Ports {
		if p.Port == "80/tcp" && p.Change != casefile.Missing {
			t.Errorf("%+v", p)
		}
	}
	file := filepath.Join(t.TempDir(), "x.xml")
	if err := os.WriteFile(file, []byte(strings.NewReplacer(`time="1"`, `time="95000"`, "Apache", "Apa\u202e\u2066che").Replace(scan)), 0o600); err != nil {
		t.Fatal(err)
	}
	s.must(nil, "import", "acme", file)
	for _, name := range []string{"graph", "changes"} {
		if out, _ = s.must(nil, name, "acme"); strings.ContainsAny(out, "\u202e\u2066\x1b") {
			t.Errorf("%s: %q", name, out)
		}
	}
	has(t, out, "80/tcp Apa") // reading the scan took the rest out
	var b bytes.Buffer
	if err := (&app{out: &b}).print(map[string]string{"x": "a\u202e\u009b2J<"}); err != nil || b.String() != "{\n  \"x\": \"a\\u202e\\u009b2J<\"\n}\n" {
		t.Errorf("%q %v", b.String(), err)
	}
	out, _ = s.must(nil, "version", "--licences")
	has(t, out, "SIL OPEN FONT LICENSE", "Kurt Jung")
}
