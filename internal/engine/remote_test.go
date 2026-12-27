package engine

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/proxy/proxytest"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// tool is one tool on the made-up host. It outlives connections.
type tool struct {
	out       string
	end       *runner.End
	done      chan struct{}
	cancelled bool
}

// host is a made-up tools host.
type host struct {
	mu      sync.Mutex
	tools   map[string]*tool
	starts  map[string]runner.Start
	allowed []runner.Allow
	deleted []string
	up      bool // the runner is there
	joins   int
	starter int
	links   []*link
	hold    bool // tools go on until finish
	vpn     madeUpVPN
	proxytest.Helper
}

func newHost() *host {
	return &host{tools: map[string]*tool{}, starts: map[string]runner.Start{}, hold: true}
}

func (h *host) finish(id, out, reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := h.tools[id]
	if t.end != nil {
		return
	}
	t.out, t.end = t.out+out, &runner.End{Reason: reason}
	close(t.done)
}

func (h *host) started() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.starts)
}

func (h *host) running(t *testing.T, id string) {
	t.Helper()
	until(t, id+" to run", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.tools[id] != nil })
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 1000 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("still waiting for %s", what)
}

// stop ends the runner and everything it runs, as after half an hour alone.
func (h *host) stop() {
	h.mu.Lock()
	h.up = false
	links := h.links
	h.links = nil
	var left []string
	for id, t := range h.tools {
		if t.end == nil {
			left = append(left, id)
		}
	}
	h.mu.Unlock()
	for _, l := range links {
		l.lose()
	}
	for _, id := range left {
		h.finish(id, "", runner.Alone)
	}
}

func (h *host) remote() *Remote {
	connect := func(changed func(bool)) *link {
		l := &link{madeUpVPN: &h.vpn, h: h, changed: changed, up: true, gone: make(chan struct{}), left: make(chan struct{})}
		h.links = append(h.links, l)
		return l
	}
	return &Remote{Name: "cloud-1", Stop: "ssh cloud-1 rogue runner stop --all", Addresses: addrs("198.51.100.1"),
		Launch: func(_ context.Context, _ string, changed func(bool)) (RemoteRunner, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.up = true
			h.starter++
			return connect(changed), nil
		},
		Join: func(_ context.Context, _ string, changed func(bool)) (RemoteRunner, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.joins++
			if !h.up {
				return nil, runner.ErrNone
			}
			return connect(changed), nil
		},
	}
}

// link is one connection to it.
type link struct {
	*madeUpVPN
	h       *host
	changed func(bool)
	mu      sync.Mutex
	up      bool
	gone    chan struct{} // the runner ended
	left    chan struct{} // Rogue closed
	over    bool
}

func (l *link) lose() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.over {
		l.up, l.over = false, true
		close(l.gone)
	}
}

func (l *link) set(up bool) {
	l.mu.Lock()
	l.up = up
	l.mu.Unlock()
	l.changed(up)
}

func (l *link) Run(ctx context.Context, id string, st runner.Start, stdout, stderr io.Writer, started func(runner.Tool)) (runner.End, error) {
	l.h.mu.Lock()
	if l.h.tools[id] != nil {
		l.h.mu.Unlock()
		return runner.End{}, errors.New("the runner has already seen this action")
	}
	t := &tool{done: make(chan struct{})}
	l.h.tools[id], l.h.starts[id] = t, st
	hold := l.h.hold && !strings.HasPrefix(id, "v-")
	l.h.mu.Unlock()
	if !hold {
		l.h.finish(id, "output of "+id, runner.Exited)
	}
	return l.Resume(ctx, id, stdout, stderr, started)
}

func (l *link) Resume(ctx context.Context, id string, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	l.h.mu.Lock()
	t := l.h.tools[id]
	l.h.mu.Unlock()
	if t == nil {
		return runner.End{}, errors.New("unknown action")
	}
	if started != nil {
		started(runner.Tool{Name: "bash", Path: "/usr/bin/bash", SHA256: strings.Repeat("b", 64)})
	}
	select {
	case <-l.left:
		return runner.End{}, runner.ErrLeft
	default:
	}
	select {
	case <-l.left:
		return runner.End{}, runner.ErrLeft
	case <-l.gone:
		return runner.End{}, runner.ErrGone
	case <-ctx.Done():
		for !l.Up() { // nobody hears it without a connection
			select {
			case <-l.left:
				return runner.End{}, runner.ErrLeft
			case <-l.gone:
				return runner.End{}, runner.ErrGone
			case <-time.After(time.Millisecond):
			}
		}
		l.h.mu.Lock()
		t.cancelled = t.end == nil
		l.h.mu.Unlock()
		l.h.finish(id, "", runner.Cancelled)
	case <-t.done:
		if !l.Up() { // it ended without Rogue
			<-l.gone
			return runner.End{}, runner.ErrGone
		}
	}
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	_, err := io.WriteString(stdout, t.out)
	return *t.end, err
}

func (l *link) Fetch(context.Context, string, string, runner.Sums, io.Writer) error {
	return runner.ErrIncomplete
}

func (l *link) Delete(id string) error {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	l.h.deleted = append(l.h.deleted, id)
	delete(l.h.tools, id)
	return nil
}
func (l *link) Inventory(context.Context) ([]runner.Tool, error) { return nil, nil }
func (l *link) Gone() <-chan struct{}                            { return l.gone }
func (l *link) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.over {
		l.up, l.over = false, true
		close(l.left)
		close(l.gone)
	}
	return nil
}
func (l *link) Proxy(ctx context.Context, id string, st runner.Start) (runner.Way, error) {
	return l.h.Helper.Proxy(ctx, id, st)
}
func (l *link) Gateway() (bool, string) { return true, "" }
func (l *link) Allow(_ context.Context, a runner.Allow) error {
	if !l.Up() {
		return runner.ErrAway
	}
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	l.h.allowed = append(l.h.allowed, a)
	return nil
}
func (l *link) Up() bool                { l.mu.Lock(); defer l.mu.Unlock(); return l.up }
func (l *link) Trouble() error          { return nil }
func (l *link) Addresses() []netip.Addr { return addrs("198.51.100.1", "10.0.0.77") }
func (l *link) Known(context.Context) ([]runner.Finished, error) {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	var out []runner.Finished
	for id, t := range l.h.tools {
		out = append(out, runner.Finished{Action: id, End: t.end})
	}
	return out, nil
}

// remoteWorld is a workspace that uses the made-up host. It can be closed and
// opened again.
type remoteWorld struct {
	*world
	h   *host
	dir string
}

func newRemoteWorld(t *testing.T) *remoteWorld {
	t.Helper()
	w := &remoteWorld{h: newHost(), dir: filepath.Join(t.TempDir(), "acme")}
	c, err := casefile.Create(ctx, w.dir, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(c.SetSetting(ctx, "operator", HostSetting, "cloud-1"), c.Close()); err != nil {
		t.Fatal(err)
	}
	w.open(t)
	t.Cleanup(func() { _ = w.Close() })
	w.scope(t, scope.Terms{Permission: scope.Client}, "10.0.0.0/24", "!10.0.0.10")
	if q, err := w.HostQuestion(ctx); err != nil || !strings.Contains(q, "cloud-1") || !strings.Contains(q, "client may need") {
		t.Errorf("%q, %v", q, err)
	}
	if _, err := w.Propose(ctx, command("nmap 10.0.0.5")); !errors.Is(err, ErrHostNotAgreed) {
		t.Errorf("%v", err)
	}
	if err := w.AgreeHost(ctx); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *remoteWorld) open(t *testing.T) {
	t.Helper()
	w.world = &world{now: time.Now().Truncate(time.Millisecond), dns: &fakeDNS{names: map[string]scope.Lookup{}}}
	in := w.world
	var err error
	w.Engine, err = Open(ctx, w.dir, Options{
		Resolver: w.dns, Now: func() time.Time { return in.now }, OS: "darwin", NoGateway: true,
		Launch: func(context.Context) (Runner, error) { return nil, errors.New("this computer runs nothing") },
		Host: func(name string) (*Remote, error) {
			if name != "cloud-1" {
				return nil, errors.New("there is no such tools host")
			}
			return w.h.remote(), nil
		},
		Events: func(ev Event) { in.mu.Lock(); in.events = append(in.events, ev); in.mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (w *remoteWorld) noted(text string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.events, func(ev Event) bool { return strings.Contains(ev.Note, text) })
}

func (w *remoteWorld) saved(t *testing.T, id int64) []casefile.Evidence {
	t.Helper()
	all, err := w.c.EvidenceList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []casefile.Evidence
	for _, line := range all {
		ev, err := w.c.Evidence(ctx, line.Number)
		if err != nil {
			t.Fatal(err)
		}
		if ev.Action == id {
			out = append(out, ev)
		}
	}
	return out
}

func (w *remoteWorld) wasDeleted(id string) bool {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	return slices.Contains(w.h.deleted, id)
}

func TestToolsOnARemoteHost(t *testing.T) {
	w := newRemoteWorld(t)
	w.h.hold = false
	if on, why := w.Gateway(); !on {
		t.Fatal(why)
	}
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	a := w.ends(t, p.ID, casefile.StateDone)
	if a.ToolsHost != "cloud-1" || !w.wasDeleted("a-1") || len(w.saved(t, p.ID)) != 1 {
		t.Errorf("%+v, %v", a, w.h.deleted)
	}
	if st := w.h.starts["a-1"]; st.Unprotected || st.Allow == nil || !st.RawSockets {
		t.Errorf("%+v", st)
	}
	// The host's own address is inside the range that may be tested.
	if p, err := w.Preview(ctx, command("nmap 10.0.0.77")); err != nil || p.Answer == action.Run {
		t.Errorf("the tools host itself: %+v, %v", p, err)
	}
}

func TestRemoteToolsGoOnWithoutRogue(t *testing.T) {
	for _, during := range []bool{true, false} { // whether it ends while Rogue is closed
		w := newRemoteWorld(t)
		p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
		w.h.running(t, "a-1")
		if got := w.Leaving(); !slices.Equal(got, []int64{p.ID}) {
			t.Errorf("leaving %v", got)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if w.h.tools["a-1"].end != nil {
			t.Fatal("closing Rogue stopped the tool")
		}
		if during {
			w.h.finish("a-1", "all of it", runner.Exited)
		}
		w.open(t)
		if a, err := w.c.Action(ctx, p.ID); err != nil || a.State != casefile.StateRunning && a.State != casefile.StateDone {
			t.Fatalf("%+v, %v", a, err)
		}
		if !during {
			w.h.finish("a-1", "all of it", runner.Exited)
		}
		w.ends(t, p.ID, casefile.StateDone)
		ev := w.saved(t, p.ID)
		if len(ev) != 1 || ev[0].Incomplete || !w.wasDeleted("a-1") || w.h.starter != 1 {
			t.Fatalf("%+v, %v", ev, w.h.deleted)
		}
		r, err := evidence.Open(ctx, w.c, ev[0].Number)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		_ = r.Close()
		if string(b) != "all of it" {
			t.Errorf("%q", b)
		}
	}
}

func TestStoppedForBeingAlone(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	w.h.tools["a-1"].out = "half"
	w.h.stop() // Rogue is open, but was away for too long
	until(t, "the note", func() bool { return w.noted("is collected the next time a tool starts") })
	if a, _ := w.c.Action(ctx, p.ID); a.State != casefile.StateRunning {
		t.Fatalf("%+v", a)
	}
	if len(w.saved(t, p.ID)) != 0 {
		t.Error("half of the output was saved as if it were everything")
	}
	w.h.hold = false
	next := w.propose(t, command("nmap 10.0.0.6"), action.Run)
	if a := w.ends(t, p.ID, casefile.StateInterrupted); !strings.Contains(a.Reason, "no connection") {
		t.Error(a.Reason)
	}
	w.ends(t, next.ID, casefile.StateDone)
	if ev := w.saved(t, p.ID); len(ev) != 1 || !ev[0].Incomplete {
		t.Errorf("%+v", ev)
	}
	if n := w.h.started(); n != 3 { // each once, and one question for the version of bash
		t.Errorf("%d tools were started", n)
	}
}

func TestHostForgotTheAction(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w.h.mu.Lock()
	delete(w.h.tools, "a-1")
	w.h.mu.Unlock()
	w.open(t)
	if a := w.ends(t, p.ID, casefile.StateInterrupted); !strings.Contains(a.Reason, "no longer has this") {
		t.Error(a.Reason)
	}
}

func TestNothingStartsNextToUnknownWork(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	remote := w.h.up
	w.h.stop()
	w.open(t)
	until(t, "the note", func() bool { return w.noted("could not look by itself") })
	if !remote || w.h.starter != 1 {
		t.Fatal("opening the workspace started a runner by itself")
	}
	if err := w.Cancel(ctx, p.ID); err == nil || !strings.Contains(err.Error(), "stop --all") {
		t.Errorf("%v", err)
	}
	w.h.hold = false
	next := w.propose(t, command("nmap 10.0.0.6"), action.Run)
	w.ends(t, p.ID, casefile.StateInterrupted)
	w.ends(t, next.ID, casefile.StateDone)
}

func TestScopeWhileAway(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	l := w.h.links[0]
	l.set(false)
	until(t, "the note", func() bool { return w.noted("stop --all") })
	queued := w.propose(t, command("nmap 10.0.0.6"), action.Run)
	rev := casefile.Revision{Terms: scope.Terms{Permission: scope.OwnLab}, Entries: entries(t, "10.0.0.0/24", "!10.0.0.5")}
	if n, _, err := w.SaveScope(ctx, rev); n != 2 || err == nil || !strings.Contains(err.Error(), "no connection to cloud-1") {
		t.Errorf("%d, %v", n, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := w.h.started(); n != 1 {
		t.Error("something started without a connection")
	}
	w.h.mu.Lock()
	w.h.hold = false
	before := len(w.h.allowed)
	w.h.mu.Unlock()
	l.set(true)
	w.ends(t, p.ID, casefile.StateCancelled)
	w.ends(t, queued.ID, casefile.StateDone)
	if len(w.h.allowed) == before {
		t.Error("the gateway did not get the newest scope")
	}
}

func TestScopeChangedBeforeClosing(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// As after a crash right after the new scope was saved.
	c, err := casefile.Open(ctx, w.dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SaveScope(ctx, "operator", casefile.Revision{Terms: scope.Terms{Permission: scope.OwnLab}, Entries: entries(t, "10.0.0.0/24", "!10.0.0.5")})
	if err := errors.Join(err, c.Close()); err != nil {
		t.Fatal(err)
	}
	stopped := w.h.tools["a-1"]
	w.open(t)
	w.ends(t, p.ID, casefile.StateCancelled)
	if !stopped.cancelled {
		t.Error("the tool goes on against an excluded address")
	}
}

func TestToolsHostIsGoneFromTheList(t *testing.T) {
	w := newRemoteWorld(t)
	p := w.propose(t, command("nmap 10.0.0.5"), action.Run)
	w.h.running(t, "a-1")
	if err := errors.Join(w.c.SetSetting(ctx, "operator", HostSetting, "old"), w.c.SetSetting(ctx, "operator", agreedSetting, "old"), w.Close()); err != nil {
		t.Fatal(err)
	}
	w.open(t) // it opens, so that another host can be chosen
	if a, _ := w.c.Action(ctx, p.ID); a.State != casefile.StateInterrupted || !strings.Contains(a.Reason, "cloud-1") {
		t.Errorf("%+v", a)
	}
	next := w.propose(t, command("nmap 10.0.0.6"), action.Run)
	if a := w.ends(t, next.ID, casefile.StateFailed); !strings.Contains(a.Reason, "no such tools host") {
		t.Error(a.Reason)
	}
}

func TestUnknownToolIsStopped(t *testing.T) {
	w := newRemoteWorld(t)
	stray := &tool{done: make(chan struct{})}
	w.h.tools["a-99"] = stray
	if err := w.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	until(t, "it to stop", func() bool { return w.wasDeleted("a-99") })
	if !stray.cancelled {
		t.Error("it was not stopped")
	}
}
