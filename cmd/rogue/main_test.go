package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"

	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

// fakeRunner starts nothing.
type fakeRunner struct {
	starts []runner.Start
	output string
	do     func(context.Context)
}

func (f *fakeRunner) Run(ctx context.Context, id string, st runner.Start, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	if started != nil {
		f.starts = append(f.starts, st)
		started(runner.Tool{Name: st.Argv[0], Path: "/usr/bin/" + st.Argv[0], SHA256: strings.Repeat("a", 64)})
		_, _ = io.WriteString(stdout, f.output)
		if f.do != nil {
			f.do(ctx)
			return runner.End{Reason: runner.Cancelled, Exit: -1}, nil
		}
	}
	return runner.End{Reason: runner.Exited}, nil
}
func (f *fakeRunner) Fetch(context.Context, string, string, runner.Sums, io.Writer) error { return nil }
func (f *fakeRunner) Delete(string) error                                                 { return nil }
func (f *fakeRunner) Inventory(context.Context) ([]runner.Tool, error) {
	return []runner.Tool{{Name: "nmap", Path: "/usr/bin/nmap", SHA256: strings.Repeat("a", 64)}}, nil
}
func (f *fakeRunner) Gone() <-chan struct{}                     { return make(chan struct{}) }
func (f *fakeRunner) Close() error                              { return nil }
func (f *fakeRunner) Gateway() (bool, string)                   { return false, "there is none in this test" }
func (f *fakeRunner) Allow(context.Context, runner.Allow) error { return nil }

type names map[string]string

func (n names) Lookup(_ context.Context, name string) (scope.Lookup, error) {
	if a, err := netip.ParseAddr(n[name]); err == nil {
		return scope.Lookup{Addrs: []netip.Addr{a}}, nil
	}
	return scope.Lookup{}, errors.New("no such name")
}

type shell struct {
	t      *testing.T
	runner *fakeRunner
	ctx    context.Context
}

func newShell(t *testing.T) *shell {
	t.Setenv("ROGUE_WORKSPACES", t.TempDir())
	t.Setenv("ROGUE_HOME", t.TempDir())
	return &shell{t: t, runner: &fakeRunner{}, ctx: context.Background()}
}

// rogue runs one command. Answers are what a person types; nil means that there
// is no terminal.
func (s *shell) rogue(answers []string, args ...string) (stdout, stderr string, err error) {
	s.t.Helper()
	var out, errs bytes.Buffer
	a := &app{in: bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n")), out: &out, err: &errs, terminal: answers != nil}
	a.opts = engine.Options{
		OS: "linux", NoGateway: true, Resolver: names{"app.acme.test": "203.0.113.5"},
		Launch:    func(context.Context) (engine.Runner, error) { return s.runner, nil },
		ToolsHost: func() []netip.Addr { return nil },
	}
	cmd := a.command()
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(s.ctx)
	return out.String(), errs.String(), err
}

func (s *shell) must(answers []string, args ...string) (stdout, stderr string) {
	s.t.Helper()
	stdout, stderr, err := s.rogue(answers, args...)
	if err != nil {
		s.t.Fatalf("rogue %s: %v\n%s%s", strings.Join(args, " "), err, stdout, stderr)
	}
	return stdout, stderr
}

func (s *shell) workspace() {
	s.t.Helper()
	s.must(nil, "new", "acme", "--permission", "own_lab", "--target", "10.0.0.0/24", "--never", "10.0.0.10", "--without-gateway")
}

func has(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("%q is missing in:\n%s", p, text)
		}
	}
}

const scan = `<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun><host><status state="up" reason="syn-ack"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache" version="2.4"/></port></ports></host>
<runstats><finished time="1"/></runstats></nmaprun>`

func TestNewAsksOneQuestionAtATime(t *testing.T) {
	s := newShell(t)
	out, _ := s.must([]string{
		"bad name", "acme", "Check the systems", "9", "3", "ACME-1", "soon", "2030-01-15", "22:00-06:00",
		"010.0.0.1", "10.0.0.0/24", "app.acme.test", "n", "y", "", "10.0.0.10", "", "y",
	}, "new")
	has(t, out, "A client asked me to", "ACME-1", "until 15 Jan 2030, 22:00 to 06:00", "22:00 to 06:00", "app.acme.test (website only)", "Never touch  10.0.0.10", "Created")
	out, _ = s.must(nil, "open", "acme", "--json")
	var o Overview
	if err := json.Unmarshal([]byte(out), &o); err != nil || o.Goal != "Check the systems" || o.Enforced || len(o.Scope) != 3 || len(o.Scope[1].Confirmed) != 1 {
		t.Errorf("%v\n%s", err, out)
	}
	if _, _, err := s.rogue([]string{}, "new", "acme"); err == nil {
		t.Error("an existing workspace was replaced")
	}
	if _, _, err := s.rogue([]string{"other", "", "1", "", "", "10.0.0.1", "", "", "n"}, "new"); err == nil {
		t.Error("created without a yes")
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("ROGUE_WORKSPACES"), "other")); err == nil {
		t.Error("something was created")
	}
	if _, _, err := s.rogue(nil, "new"); !errors.Is(err, errNobody) {
		t.Errorf("without a terminal: %v", err)
	}
	for _, bad := range [][]string{{"--permission", "sure"}, {"--permission", "own_lab", "--target", "10.0.0.0/99"}, {"--permission", "own_lab", "--target", "!10.0.0.1"}, {"--permission", "own_lab", "--hours", "9-5"}} {
		if _, _, err := s.rogue(nil, append([]string{"new", "bad"}, bad...)...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestRunBuiltInAction(t *testing.T) {
	s := newShell(t)
	s.workspace()
	s.runner.output = scan
	out, errs := s.must(nil, "run", "acme", "service_scan", "10.0.0.5", "--set", "ports=100")
	has(t, out, "10.0.0.5 80/tcp open Apache 2.4")
	has(t, errs, "NOT ENFORCED", "nmap", "in scope", "Saved as E-001")
	out, _ = s.must(nil, "open", "acme")
	has(t, out, "NOT ENFORCED", "10.0.0.5 80/tcp open Apache 2.4", "E-001", "done: ")
	out, _ = s.must(nil, "run", "acme", "service-scan", "10.0.0.5", "--json")
	var r Result
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.State != "done" || r.Enforced || len(r.Evidence) != 1 || len(r.Found.Services) != 1 {
		t.Errorf("%v\n%s", err, out)
	}
	for _, bad := range [][]string{{"launch", "10.0.0.5"}, {"service_scan", "10.0.0.5", "--set", "x"}, {"service_scan", "10.0.0.5", "--set", "x=1"}} {
		if _, _, err := s.rogue(nil, append([]string{"run", "acme"}, bad...)...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestRunRefusesWithoutAnAnswer(t *testing.T) {
	s := newShell(t)
	s.workspace()
	for _, c := range []struct {
		command string
		answers []string
		runs    bool
	}{
		{"nmap 10.0.0.10", []string{"y", "10.0.0.10"}, false}, // excluded
		{"nmap $X", nil, false},
		{"nmap $X", []string{"n"}, false},
		{"nmap $X", []string{""}, false},
		{"nmap $X", []string{"y"}, true},
		{"nmap 192.0.2.1", nil, false},
		{"nmap 192.0.2.1", []string{"y"}, false},
		{"nmap 192.0.2.1", []string{"192.0.2.1"}, true},
	} {
		before := len(s.runner.starts)
		_, errs, err := s.rogue(c.answers, "run", "acme", "command", c.command)
		if ran := len(s.runner.starts) > before; ran != c.runs || (err == nil) != c.runs {
			t.Errorf("%s %q: ran %v, %v\n%s", c.command, c.answers, ran, err, errs)
		}
	}
	s.must(nil, "new", "strict", "--permission", "own_lab", "--target", "10.0.0.0/24")
	if _, _, err := s.rogue(nil, "run", "strict", "command", "nmap 10.0.0.5"); !errors.Is(err, errNobody) {
		t.Errorf("ran without the gateway: %v", err)
	}
	if _, _, err := s.rogue([]string{"n"}, "run", "strict", "command", "nmap 10.0.0.5"); err == nil {
		t.Error("ran after a no")
	}
	s.must([]string{"y"}, "run", "strict", "command", "nmap 10.0.0.5")
	s.must(nil, "run", "strict", "command", "nmap 10.0.0.5") // asked only once
}

func TestTargetsCannotControlTheTerminal(t *testing.T) {
	s := newShell(t)
	s.workspace()
	s.runner.output = "a\x1b]0;owned\x07\x1b[2J\u009b1mb\u202e\ttab\nend"
	out, _ := s.must(nil, "run", "acme", "command", "nmap 10.0.0.5")
	if out != "a]0;owned[2J1mb\ttab\nend" {
		t.Errorf("%q", out)
	}
	var b bytes.Buffer
	w := link.Screen{W: &b}
	for _, c := range []byte("é\x1b€") { // one byte at a time
		w.Add(string([]byte{c}))
	}
	if b.String() != "é€" {
		t.Errorf("%q", b.String())
	}
	if got := link.Escape("nmap\u202e x\x1b\n"); got != `nmap\u202e x\u001b\n` {
		t.Errorf("%q", got)
	}
}

func TestTypedPasswords(t *testing.T) {
	s := newShell(t)
	s.workspace()
	const password = "Zebra-made-up-1"
	command := strings.Join([]string{"curl", "-u", "admin:" + password, "http://10.0.0.5/"}, " ")
	_, errs := s.must([]string{"Bad Name", "web"}, "run", "acme", "command", command)
	has(t, errs, "admin:{{cred:web}}")
	st := s.runner.starts[0]
	if strings.Contains(strings.Join(st.Argv, " "), password) || st.Env["ROGUE_CRED_1"] != password {
		t.Errorf("%+v", st)
	}
	_, errs2 := s.must([]string{""}, "run", "acme", "command", command)
	has(t, errs2, "admin:[hidden]")
	if strings.Contains(errs+errs2, password) {
		t.Error("the password was shown")
	}
}

func TestCtrlC(t *testing.T) {
	s := newShell(t)
	s.workspace()
	ctx, stop := context.WithCancel(context.Background())
	s.ctx = ctx
	s.runner.output = "partial"
	s.runner.do = func(run context.Context) { stop(); <-run.Done() }
	out, errs, err := s.rogue(nil, "run", "acme", "command", "nmap 10.0.0.5")
	if err == nil || !strings.HasPrefix(err.Error(), "cancelled") || out != "partial" {
		t.Errorf("%v %q", err, out)
	}
	has(t, errs, "Stopping", "Saved as E-001")
}

func TestImportInventoryVersion(t *testing.T) {
	s := newShell(t)
	s.workspace()
	file := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(file, []byte(scan), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errs := s.must(nil, "import", "acme", file)
	has(t, out, "80/tcp open")
	has(t, errs, "NOT ENFORCED")
	out, _ = s.must(nil, "import", "acme", file)
	has(t, out, "already here as E-001")
	out, _ = s.must(nil, "inventory")
	has(t, out, "nmap", "page_check is unavailable: curl is not installed")
	out, _ = s.must(nil, "version", "--json")
	has(t, out, `"version"`)
	if _, _, err := s.rogue(nil, "open", "nothing"); err == nil {
		t.Error("opened a workspace that does not exist")
	}
	if _, _, err := s.rogue(nil, "open", "../x"); err == nil {
		t.Error("opened a folder that is not a workspace")
	}
}

func TestLockWarning(t *testing.T) {
	const warning = "This may lock accounts. Does the client allow it?"
	s := newShell(t)
	s.workspace()
	for _, c := range []struct {
		command    string
		answers    []string
		warn, runs bool
	}{
		{"hydra -l a -P /x/list.txt 10.0.0.5 ssh", nil, false, false}, // nobody to ask
		{"hydra -l a -P /x/list.txt 10.0.0.5 ssh", []string{"n"}, true, false},
		{"hydra -l a -P /x/list.txt 10.0.0.5 ssh", []string{""}, true, false},
		{"hydra -l a -P /x/list.txt 10.0.0.5 ssh", []string{"y"}, true, true},
		{"hydra -l a -P /x/list.txt 10.0.0.5 ssh", []string{"n"}, true, false}, // asked every time
		{"hydra -l a -P /x/list.txt 192.0.2.1 ssh", []string{"y", "192.0.2.1"}, true, true},
		{"hydra -l a -P /x/list.txt 192.0.2.1 ssh", []string{"n", "192.0.2.1"}, true, false},
		{"sudo hydra -l a -P /x/list.txt 10.0.0.5 ssh", []string{"y", "n"}, true, false},
		{"ssh root@10.0.0.5", nil, false, true},
	} {
		before := len(s.runner.starts)
		_, errs, err := s.rogue(c.answers, "run", "acme", "command", c.command)
		if ran := len(s.runner.starts) > before; ran != c.runs || strings.Contains(errs, warning) != c.warn {
			t.Errorf("%s %q: ran %v, %v\n%s", c.command, c.answers, ran, err, errs)
		}
	}
}

// A tool prints while Rogue writes its own lines, often to one terminal.
func TestOutputTakesTurns(t *testing.T) {
	var both bytes.Buffer
	a := &app{out: &both, err: &both}
	a.command()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				a.say("from Rogue")
				_, _ = fmt.Fprintln(a.out, "from a tool")
			}
		})
	}
	wg.Wait()
	for line := range strings.Lines(both.String()) {
		if line != "from Rogue\n" && line != "from a tool\n" {
			t.Fatalf("mixed up: %q", line)
		}
	}
}
