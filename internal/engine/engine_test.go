package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/proxy/proxytest"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

var ctx = context.Background()

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

// fakeRunner starts nothing. Each run does what the test tells it to.
type fakeRunner struct {
	proxytest.Helper
	noGate   string // why the gateway did not start
	allowed  []runner.Allow
	allowErr error
	mu       sync.Mutex
	starts   map[string]runner.Start
	order    []string
	deleted  []string
	do       func(ctx context.Context, id string, out io.Writer) (runner.End, error)
	gone     chan struct{}
	closed   bool
}

func ended(reason string, exit int) (runner.End, error) {
	return runner.End{Reason: reason, Exit: exit}, nil
}

func (f *fakeRunner) Run(ctx context.Context, id string, st runner.Start, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	if strings.HasPrefix(id, "v-") {
		_, _ = io.WriteString(stdout, "\n"+st.Argv[0]+" version 1\nmore\n")
		return ended(runner.Exited, 0)
	}
	f.mu.Lock()
	f.starts[id] = st
	f.order = append(f.order, id)
	do := f.do
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(st.Argv[0]))
	started(runner.Tool{Name: st.Argv[0], Path: "/usr/bin/" + st.Argv[0], SHA256: hex.EncodeToString(sum[:])})
	if do == nil {
		_, _ = io.WriteString(stdout, "output of "+id)
		return ended(runner.Exited, 0)
	}
	return do(ctx, id, stdout)
}

func (f *fakeRunner) Fetch(_ context.Context, id, stream string, _ runner.Sums, w io.Writer) error {
	if stream == runner.Stdout {
		_, _ = io.WriteString(w, "fetched "+id)
	}
	return nil
}

func (f *fakeRunner) Delete(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, id)
	return nil
}
func (f *fakeRunner) Inventory(context.Context) ([]runner.Tool, error) {
	return []runner.Tool{{Name: "nmap", Path: "/usr/bin/nmap", SHA256: strings.Repeat("a", 64)}}, nil
}
func (f *fakeRunner) Gone() <-chan struct{}   { return f.gone }
func (f *fakeRunner) Close() error            { f.closed = true; return nil }
func (f *fakeRunner) Gateway() (bool, string) { return f.noGate == "", f.noGate }
func (f *fakeRunner) Allow(_ context.Context, a runner.Allow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowed = append(f.allowed, a)
	return f.allowErr
}

func (f *fakeRunner) started() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.order)
}

// untilCancelled runs until it is told to stop.
func untilCancelled(ctx context.Context, _ string, out io.Writer) (runner.End, error) {
	_, _ = io.WriteString(out, "partial")
	<-ctx.Done()
	return ended(runner.Cancelled, -1)
}

type world struct {
	*Engine
	run    *fakeRunner
	dns    *fakeDNS
	now    time.Time
	mu     sync.Mutex
	events []Event
}

func (w *world) text(id int64) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var b strings.Builder
	for _, ev := range w.events {
		if ev.Action == id {
			b.WriteString(ev.Text)
		}
	}
	return b.String()
}

func newWorld(t *testing.T, scopeText ...string) *world {
	t.Helper()
	w := &world{run: &fakeRunner{starts: map[string]runner.Start{}, gone: make(chan struct{})}, now: time.Now().Truncate(time.Millisecond),
		dns: &fakeDNS{names: map[string]scope.Lookup{"app.acme.test": {Addrs: addrs("203.0.113.5")}, "new.test": {Addrs: addrs("203.0.113.9")}}}}
	c, err := casefile.Create(ctx, filepath.Join(t.TempDir(), "acme"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	w.Engine = newEngine(c, Options{
		Resolver: w.dns, Launch: func(context.Context) (Runner, error) { return w.run, nil }, OS: "linux", NoGateway: true,
		Now: func() time.Time { return w.now }, ToolsHost: func() []netip.Addr { return addrs("192.0.2.77") },
		Events: func(ev Event) { w.mu.Lock(); w.events = append(w.events, ev); w.mu.Unlock() },
	})
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	if scopeText == nil {
		scopeText = []string{"10.0.0.0/24", "!10.0.0.10", "app.acme.test"}
	}
	w.scope(t, scope.Terms{Permission: scope.OwnLab}, scopeText...)
	if err := w.AllowUnprotected(ctx); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) scope(t *testing.T, terms scope.Terms, texts ...string) []int64 {
	t.Helper()
	es := entries(t, texts...)
	for i := range es {
		if es[i].Value == "app.acme.test" {
			es[i].Confirmed = addrs("203.0.113.5")
		}
	}
	_, stopped, err := w.SaveScope(ctx, casefile.Revision{Terms: terms, Entries: es})
	if err != nil {
		t.Fatal(err)
	}
	return stopped
}

func command(text string) Ask {
	return Ask{Actor: action.Operator, Mode: action.ByHand, Kind: action.Command, Command: text}
}

func builtin(k action.Kind, field, value string) Ask {
	return Ask{Actor: action.Operator, Mode: action.ByHand, Kind: k, Fields: map[string]string{field: value}}
}

func (w *world) propose(t *testing.T, a Ask, want action.Answer) Proposal {
	t.Helper()
	p, err := w.Propose(ctx, a)
	if err != nil {
		t.Fatalf("%s %v: %v", a.Command, a.Fields, err)
	}
	if p.Answer != want {
		t.Fatalf("%s: %s (%s), want %s", p.Command, p.Answer, p.Reason, want)
	}
	return p
}

func (w *world) ends(t *testing.T, id int64, want casefile.State) casefile.Action {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	a, err := w.Wait(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.State != want {
		t.Fatalf("%s: %s (%s), want %s", a.Command, a.State, a.Reason, want)
	}
	return a
}

func (w *world) evidence(t *testing.T, number int64) (casefile.Evidence, string) {
	t.Helper()
	ev, err := w.c.Evidence(ctx, number)
	if err != nil {
		t.Fatal(err)
	}
	r, err := evidence.Open(ctx, w.c, number)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return ev, string(b)
}

func TestWholePath(t *testing.T) {
	w := newWorld(t)
	p := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	a := w.ends(t, p.ID, casefile.StateDone)
	if a.Tool.Path != "/usr/bin/nmap" || a.Tool.Version != "nmap version 1" || a.Tool.Hash == "" || a.Command != p.Command {
		t.Errorf("%+v", a)
	}
	id := fmt.Sprintf("a-%d", p.ID)
	ev, text := w.evidence(t, 1)
	if text != "output of "+id || ev.Action != p.ID || ev.Incomplete || ev.Sensitive {
		t.Errorf("%+v %q", ev, text)
	}
	if st := w.run.starts[id]; !st.Unprotected || !st.RawSockets || st.Argv[0] != "nmap" || st.TimeLimit != 30*time.Minute {
		t.Errorf("%+v", st)
	}
	if !slices.Contains(w.run.deleted, id) {
		t.Error("the output was left on the tools host")
	}
	if left, _ := filepath.Glob(filepath.Join(w.c.Dir(), ".rogue", outputPrefix+"*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if w.text(p.ID) != text {
		t.Errorf("shown %q", w.text(p.ID))
	}
	if _, err := w.c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
}

func TestNothingRefusedEverRuns(t *testing.T) {
	w := newWorld(t)
	for _, text := range []string{"nmap 10.0.0.10", "nmap 10.0.0.0/24", "nmap $X 10.0.0.10"} {
		p := w.propose(t, command(text), action.Refuse)
		w.ends(t, p.ID, casefile.StateRefused)
		if err := w.Approve(ctx, p.ID, "10.0.0.10", false); !errors.Is(err, casefile.ErrWrongState) {
			t.Errorf("a refused action was approved: %v", err)
		}
	}
	agent := command("nmap 192.0.2.1")
	agent.Actor, agent.Mode = action.Agent, action.PlanMode
	w.propose(t, agent, action.Refuse)
	agent.Mode, agent.Command = action.Learn, "nmap 10.0.0.5"
	w.propose(t, agent, action.Suggest)
	agent.Mode = action.AutoMode
	w.propose(t, agent, action.Hold)
	if got := w.run.started(); len(got) != 0 {
		t.Errorf("ran %v", got)
	}
}

func TestNeedsPermissionToRunWithoutTheGateway(t *testing.T) {
	w := newWorld(t)
	if err := w.c.SetSetting(ctx, "operator", UnprotectedSetting, ""); err != nil {
		t.Fatal(err)
	}
	if p := w.propose(t, command("nmap 10.0.0.5"), action.Refuse); !strings.Contains(p.Reason, "gateway") {
		t.Error(p.Reason)
	}
	agent := command("nmap 10.0.0.5")
	agent.Actor, agent.Mode = action.Agent, action.PlanMode
	w.propose(t, agent, action.Refuse)
	agent.Mode = action.Learn // a suggestion runs nothing, so it may be made
	p := w.propose(t, agent, action.Suggest)
	if err := w.Approve(ctx, p.ID, "", true); !errors.Is(err, casefile.ErrWrongState) || len(w.run.started()) != 0 {
		t.Errorf("a suggestion can run: %v", err)
	}
}

func TestApproval(t *testing.T) {
	w := newWorld(t)
	p := w.propose(t, command("nmap 192.0.2.1"), action.TypeHost)
	if err := w.Approve(ctx, p.ID, "yes", false); !errors.Is(err, ErrWrongHost) {
		t.Errorf("typed something else: %v", err)
	}
	if err := w.Approve(ctx, p.ID, "192.0.2.1", false); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateDone)

	p = w.propose(t, command("nmap $X"), action.Ask)
	if err := w.Decline(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateDeclined)
	if len(w.run.started()) != 1 {
		t.Errorf("ran %v", w.run.started())
	}
}

func TestAgentCannotRepeatWhatWasDeclined(t *testing.T) {
	w := newWorld(t)
	ask := builtin(action.ServiceScan, "target", "10.0.0.5")
	ask.Actor, ask.Mode = action.Agent, action.PlanMode
	p := w.propose(t, ask, action.Ask)
	if err := w.Decline(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.propose(t, ask, action.Refuse)
	raw := command("masscan -p80 10.0.0.0/29")
	raw.Actor, raw.Mode = action.Agent, action.PlanMode
	w.propose(t, raw, action.Refuse)
	// Until the operator asks for it.
	own := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	w.ends(t, own.ID, casefile.StateDone)
	w.propose(t, ask, action.Ask)
}

func TestScopeIsCheckedAgainBeforeRunning(t *testing.T) {
	w := newWorld(t)
	w.run.do = untilCancelled
	var first []Proposal
	for i := range atOnce { // fill every place
		first = append(first, w.propose(t, command(fmt.Sprintf("nmap 10.0.0.2%d", i)), action.Run))
	}
	for len(w.run.started()) < atOnce {
		time.Sleep(time.Millisecond)
	}
	waiting := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	moved := w.propose(t, builtin(action.PageCheck, "url", "http://app.acme.test/"), action.Run)
	outside := w.propose(t, command("nmap new.test"), action.TypeHost)
	if err := w.Approve(ctx, outside.ID, "new.test", false); err != nil {
		t.Fatal(err)
	}
	w.dns.mu.Lock()
	w.dns.names["app.acme.test"] = scope.Lookup{Addrs: addrs("203.0.113.66")}
	w.dns.names["new.test"] = scope.Lookup{Addrs: addrs("203.0.113.67")}
	w.dns.mu.Unlock()
	stopped := w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/24", "!10.0.0.5", "!10.0.0.20", "app.acme.test")
	if !slices.Equal(stopped, []int64{first[0].ID}) {
		t.Errorf("stopped %v, want only %d", stopped, first[0].ID)
	}
	if a := w.ends(t, first[0].ID, casefile.StateCancelled); a.Reason != errScope.Error() {
		t.Error(a.Reason)
	}
	for _, id := range []int64{waiting.ID, moved.ID, outside.ID} {
		w.ends(t, id, casefile.StateRefused)
	}
	if got := len(w.run.started()); got != atOnce {
		t.Errorf("%d started", got)
	}
	for _, p := range first[1:] {
		if err := w.Cancel(ctx, p.ID); err != nil {
			t.Error(err)
		}
		w.ends(t, p.ID, casefile.StateCancelled)
	}
	if ev, text := w.evidence(t, 1); !ev.Incomplete || text != "partial" {
		t.Errorf("%+v %q", ev, text)
	}
}

// settles waits until this many tools started, which can take long on a busy
// computer, and then a moment more, so that one too many shows up as well.
func (w *world) settles(tools int) {
	for limit := time.Now().Add(20 * time.Second); len(w.run.started()) < tools && time.Now().Before(limit); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
}

func TestAtMostThreeAndWithinTheSpeedLimit(t *testing.T) {
	w := newWorld(t, "10.0.0.0/16")
	w.run.do = untilCancelled
	big := w.propose(t, builtin(action.FindHosts, "target", "10.0.1.0/24"), action.Run) // takes all 300
	small := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	w.settles(1)
	if got := w.run.started(); len(got) != 1 {
		t.Errorf("started %v", got)
	}
	if err := w.Cancel(ctx, small.ID); err != nil { // before it started
		t.Fatal(err)
	}
	w.ends(t, small.ID, casefile.StateCancelled)
	if err := w.Cancel(ctx, big.ID); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := range 5 {
		ids = append(ids, w.propose(t, builtin(action.ServiceScan, "target", fmt.Sprintf("10.0.0.%d", i+1)), action.Run).ID)
	}
	w.settles(1 + atOnce)
	if got := w.run.started(); len(got) != 1+atOnce {
		t.Errorf("started %v", got)
	}
	for _, id := range ids {
		if err := w.Cancel(ctx, id); err != nil {
			t.Error(err)
		}
	}
	if left := w.Working(); len(left) != 0 {
		t.Errorf("still working: %v", left)
	}
}

func TestTestingTimes(t *testing.T) {
	w := newWorld(t)
	w.scope(t, scope.Terms{Permission: scope.OwnLab, Expires: w.now.Add(5 * time.Minute)}, "10.0.0.0/24")
	p := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	st := w.run.starts[fmt.Sprintf("a-%d", p.ID)]
	if st.TimeLimit != 5*time.Minute || st.EndsAt.Sub(w.now).Round(time.Second) != 5*time.Minute || len(p.Warnings) == 0 {
		t.Errorf("%v %v %v", st.TimeLimit, st.EndsAt, p.Warnings)
	}
	w.now = w.now.Add(6 * time.Minute)
	w.propose(t, command("nmap 10.0.0.5"), action.Refuse)
	w.scope(t, scope.Terms{Permission: scope.NoPermission}, "10.0.0.0/24")
	w.propose(t, command("nmap 10.0.0.5"), action.Refuse)
}

func TestHowRunsEnd(t *testing.T) {
	for name, c := range map[string]struct {
		do         func(context.Context, string, io.Writer) (runner.End, error)
		want       casefile.State
		incomplete bool
		text       string
	}{
		"code 1":   {func(context.Context, string, io.Writer) (runner.End, error) { return ended(runner.Exited, 1) }, casefile.StateFailed, false, ""},
		"time":     {func(context.Context, string, io.Writer) (runner.End, error) { return ended(runner.TimedOut, -1) }, casefile.StateFailed, true, ""},
		"too much": {func(context.Context, string, io.Writer) (runner.End, error) { return ended(runner.TooMuch, -1) }, casefile.StateFailed, true, ""},
		"gone": {func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
			_, _ = io.WriteString(out, "half")
			return runner.End{}, runner.ErrGone
		}, casefile.StateInterrupted, true, "half"},
		"a gap": {func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
			_, _ = io.WriteString(out, "ha")
			return runner.End{Reason: runner.Exited}, runner.ErrIncomplete
		}, casefile.StateDone, false, "fetched a-1"},
	} {
		w := newWorld(t)
		w.run.do = c.do
		p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
		w.ends(t, p.ID, c.want)
		if ev, text := w.evidence(t, 1); ev.Incomplete != c.incomplete || text != c.text {
			t.Errorf("%s: %+v %q", name, ev, text)
		}
	}
}

func TestEvidenceThatCannotBeSaved(t *testing.T) {
	w := newWorld(t)
	w.run.do = func(context.Context, string, io.Writer) (runner.End, error) {
		_ = os.RemoveAll(filepath.Join(w.c.Dir(), "evidence"))
		return ended(runner.Exited, 0)
	}
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	if a := w.ends(t, p.ID, casefile.StateFailed); !strings.Contains(a.Reason, "evidence") {
		t.Error(a.Reason)
	}
}

func TestCredentialsAreNeverSaved(t *testing.T) {
	const secret = "c0rrect-h0rse"
	w := newWorld(t)
	if err := w.AddKeychainCredential(ctx, "admin", secret); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACME_TOKEN", "t0ken-t0ken")
	if err := w.AddEnvironmentCredential(ctx, "tok", "ACME_TOKEN"); err != nil {
		t.Fatal(err)
	}
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, "welcome admin:c0rrect-")
		_, _ = io.WriteString(out, "h0rse!")
		return ended(runner.Exited, 0)
	}
	p := w.propose(t, command("curl -u 'admin:{{cred:admin}}' -H 'X-Api-Key: {{cred:tok}}' http://10.0.0.5/"), action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	st := w.run.starts[fmt.Sprintf("a-%d", p.ID)]
	if strings.Contains(strings.Join(st.Argv, " "), secret) || st.Env["ROGUE_CRED_1"] != secret || st.Env["ROGUE_CRED_2"] != "t0ken-t0ken" {
		t.Errorf("%+v", st)
	}
	if got := w.text(p.ID); got != "welcome admin:{{cred:admin}}!" {
		t.Errorf("shown: %q", got)
	}
	if ev, text := w.evidence(t, 1); !ev.Sensitive || !strings.Contains(text, secret) {
		t.Errorf("the original must stay as it was: %+v %q", ev, text)
	}
	// A password typed in plain text.
	w.run.do = nil
	p = w.propose(t, command("curl -u admin:hunter2hunter2 http://10.0.0.5/"), action.Run)
	a := w.ends(t, p.ID, casefile.StateDone)
	if !strings.Contains(a.Command, "admin:"+hiddenPassword) {
		t.Error(a.Command)
	}
	_ = filepath.WalkDir(w.c.Dir(), func(path string, d os.DirEntry, _ error) error {
		if d.IsDir() || strings.Contains(path, "/evidence/") {
			return nil
		}
		b, _ := os.ReadFile(path)
		for _, s := range []string{secret, "hunter2hunter2", "t0ken-t0ken"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%s holds a credential", path)
			}
		}
		return nil
	})
	// One that does not exist.
	p = w.propose(t, command("curl -u 'a:{{cred:nobody}}' http://10.0.0.5/"), action.Run)
	w.ends(t, p.ID, casefile.StateFailed)
}

func TestTargetFilesAreCopied(t *testing.T) {
	w := newWorld(t)
	folder := t.TempDir()
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(folder, "targets.txt"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("10.0.0.5\n")
	ask := command("nmap -iL targets.txt")
	ask.Folder = folder
	p := w.propose(t, ask, action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	if got := string(w.run.starts[fmt.Sprintf("a-%d", p.ID)].Files["targets.txt"]); got != "10.0.0.5\n" {
		t.Errorf("%q", got)
	}
	write("10.0.0.10\n")
	w.propose(t, ask, action.Refuse)
}

func TestClosingInterruptsWork(t *testing.T) {
	w := newWorld(t)
	w.run.do = untilCancelled
	running := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	asked := w.propose(t, command("nmap $X"), action.Ask)
	for len(w.run.started()) == 0 {
		time.Sleep(time.Millisecond)
	}
	dir := w.c.Dir()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !w.run.closed {
		t.Error("the runner was left running")
	}
	e, err := Open(ctx, dir, w.opts)
	if err != nil {
		t.Fatal(err)
	}
	w.Engine = e
	w.ends(t, running.ID, casefile.StateInterrupted)
	w.ends(t, asked.ID, casefile.StateInterrupted)
	if ev, _ := w.evidence(t, 1); !ev.Incomplete {
		t.Error("the partial output should be marked incomplete")
	}
}

const scanXML = `<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun><host><status state="up" reason="syn-ack"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache c0rrect-h0rse"/></port></ports></host>
<runstats><finished time="1"/></runstats></nmaprun>`

func TestResultsReachTheCase(t *testing.T) {
	w := newWorld(t)
	if err := w.AddKeychainCredential(ctx, "admin", "c0rrect-h0rse"); err != nil {
		t.Fatal(err)
	}
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, scanXML)
		return ended(runner.Exited, 0)
	}
	p := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	s, err := w.c.Services(ctx)
	if err != nil || len(s) != 1 || s[0].Port != 80 || s[0].Evidence != "E-001" || s[0].Product != "Apache {{cred:admin}}" {
		t.Errorf("%+v, %v", s, err)
	}
	// Output that cannot be read is still evidence.
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, "garbage")
		return ended(runner.Exited, 0)
	}
	p = w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	if _, text := w.evidence(t, 2); text != "garbage" {
		t.Errorf("%q", text)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.ContainsFunc(w.events, func(ev Event) bool { return ev.Action == p.ID && strings.Contains(ev.Note, "could be read") }) {
		t.Error("nobody was told")
	}
}

func TestImport(t *testing.T) {
	w := newWorld(t)
	file := filepath.Join(t.TempDir(), "scan.txt") // the name says nothing
	write := func(text string) {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(scanXML)
	got, err := w.Import(ctx, file)
	if err != nil || got.Before || got.Evidence != "E-001" || len(got.Facts.Services) != 1 {
		t.Fatalf("%+v, %v", got, err)
	}
	if again, err := w.Import(ctx, file); err != nil || !again.Before || again.Evidence != "E-001" {
		t.Errorf("%+v, %v", again, err)
	}
	for _, text := range []string{scanXML[:len(scanXML)-40], "hello", strings.Replace(scanXML, "nmaprun>", `nmaprun SYSTEM "x">`, 1)} {
		write(text)
		if got, err := w.Import(ctx, file); err == nil {
			t.Errorf("imported %+v", got)
		}
	}
	if s, _ := w.c.Services(ctx); len(s) != 1 {
		t.Errorf("%+v", s)
	}
	if _, err := w.c.Evidence(ctx, 2); err == nil {
		t.Error("a failed import left evidence behind")
	}
}

func TestManyPasswordsNeedTheirOwnYes(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		command, typed string
		want           action.Answer
	}{
		{"hydra -l admin -P /usr/share/wordlists/x.txt 10.0.0.5 ssh", "", action.Ask},
		{"hydra -l admin -P /usr/share/wordlists/x.txt 192.0.2.1 ssh", "192.0.2.1", action.TypeHost},
	} {
		before := len(w.run.started())
		p := w.propose(t, command(c.command), c.want)
		if p.Confirm != action.LockWarning {
			t.Errorf("%s: no warning", c.command)
		}
		if err := w.Approve(ctx, p.ID, c.typed, false); !errors.Is(err, ErrNotConfirmed) {
			t.Errorf("%s: approved without the yes: %v", c.command, err)
		}
		if len(w.run.started()) != before {
			t.Error("it ran before the yes")
		}
		if err := w.Approve(ctx, p.ID, c.typed, true); err != nil {
			t.Fatal(err)
		}
		w.ends(t, p.ID, casefile.StateDone)
	}
	p := w.propose(t, command("hydra -l admin -p {{cred:x}} 10.0.0.5 ssh"), action.Run) // one login
	w.ends(t, p.ID, casefile.StateFailed)                                               // there is no such credential
}

func TestWhatWasShownIsWhatRuns(t *testing.T) {
	w := newWorld(t)
	changed := errors.New("changed")
	ask := builtin(action.ServiceScan, "target", "10.0.0.5")
	var seen string
	ask.Agree = func(p Proposal) error { seen = p.Command; return changed }
	if _, err := w.Propose(ctx, ask); !errors.Is(err, changed) || !strings.Contains(seen, "10.0.0.5") {
		t.Fatalf("%v, %q", err, seen)
	}
	if a, err := w.c.LastActions(ctx, 1); err != nil || len(a) != 0 || len(w.run.started()) != 0 {
		t.Errorf("something was saved or started: %+v, %v", a, err)
	}
	ask.Agree = func(Proposal) error { return nil }
	w.ends(t, w.propose(t, ask, action.Run).ID, casefile.StateDone)
}

func TestImportLeavesExcludedHostsOut(t *testing.T) {
	w := newWorld(t)
	file := filepath.Join(t.TempDir(), "scan.xml")
	text := strings.ReplaceAll(scanXML, "10.0.0.5", "10.0.0.10")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil || text == scanXML {
		t.Fatal(err)
	}
	look, err := w.LookAt(ctx, file)
	if err != nil || look.Evidence != "" || !slices.Equal(look.Excluded, []string{"10.0.0.10"}) || len(look.Facts.Services) != 0 {
		t.Fatalf("%+v, %v", look, err)
	}
	if _, err := w.c.Evidence(ctx, 1); err == nil {
		t.Error("looking at a file saved it")
	}
	if _, err := w.Import(ctx, file); err != nil {
		t.Fatal(err)
	}
	if s, _ := w.c.Services(ctx); len(s) != 0 {
		t.Errorf("%+v", s)
	}
	if hits, _ := w.c.Search(ctx, "10.0.0.10"); len(hits) != 0 {
		t.Errorf("search finds an excluded host: %+v", hits)
	}
	got, err := w.Content(ctx, 1)
	if err != nil || !strings.Contains(got.Text, "10.0.0.10") || got.Facts == nil {
		t.Errorf("the original must stay whole: %v", err)
	}
}

func TestContentHidesCredentials(t *testing.T) {
	w := newWorld(t)
	if err := w.AddKeychainCredential(ctx, "web", "hunter2-long"); err != nil {
		t.Fatal(err)
	}
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, "the password is hunter2-long")
		return ended(runner.Exited, 0)
	}
	w.ends(t, w.propose(t, command("nmap 10.0.0.5"), action.Run).ID, casefile.StateDone)
	got, err := w.Content(ctx, 1)
	if err != nil || !got.Hidden || strings.Contains(got.Text, "hunter2") || got.Facts != nil {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestReady(t *testing.T) {
	w := newWorld(t)
	if w.Ready() {
		t.Error("ready before the runner started")
	}
	if missing, err := w.Missing(ctx); err != nil || missing[action.ServiceScan] != "" || missing[action.KnownIssues] == "" {
		t.Error(missing, err)
	}
	if err := w.Prepare(ctx); err != nil || !w.Ready() {
		t.Error(err)
	}
	if missing, err := w.Missing(ctx); err != nil || !strings.Contains(missing[action.WebFingerprint], "whatweb") {
		t.Error(missing, err)
	}
	close(w.run.gone)
	if w.Ready() {
		t.Error("ready although the runner is gone")
	}
}

// A refused scan comes with a way to run it without the excluded part, if there
// is one. It is checked like any other request.
func TestInstead(t *testing.T) {
	w := newWorld(t, "10.0.0.0/24", "!10.0.0.10")
	for _, c := range []struct {
		target string
		want   bool
	}{{"10.0.0.0/24", true}, {"10.0.0.10", false}, {"10.0.0.0/23", false}, {"10.0.0.5", false}} {
		p, err := w.Preview(ctx, builtin(action.FindHosts, "target", c.target))
		if err != nil {
			t.Fatal(err)
		}
		if (p.Instead != nil) != c.want {
			t.Errorf("%s: %s, instead %v", c.target, p.Answer, p.Instead)
		}
		if p.Instead == nil {
			continue
		}
		if p.Answer != action.Refuse {
			t.Errorf("%s: %s", c.target, p.Answer)
		}
		other, err := w.Preview(ctx, *p.Instead)
		if err != nil || other.Answer != action.Run || !strings.Contains(other.Command, "--exclude 10.0.0.10") {
			t.Errorf("%s: %s %s %v", c.target, other.Command, other.Answer, err)
		}
	}
	if n := len(w.run.started()); n != 0 {
		t.Errorf("%d tools ran", n)
	}
}
