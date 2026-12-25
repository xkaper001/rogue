package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const someWorkspace = "0123456789abcdef"

// home is a runner that stays, without root and without tools it could start.
type home struct {
	*server
	t      *testing.T
	socket string
	ended  chan error
}

func staying(t *testing.T, root string, change func(*server)) *home {
	t.Helper()
	dir, err := os.MkdirTemp("", "r") // short, because a socket's path must be
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	s := &server{root: root, nobody: true, limit: maxOutput, uid: firstUID + 1000, workspace: someWorkspace, quit: make(chan struct{})}
	if err := s.recall(); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(s)
	}
	h := &home{s, t, filepath.Join(dir, "s.sock"), make(chan error, 1)}
	ln, err := net.Listen("unix", h.socket)
	if err != nil {
		t.Fatal(err)
	}
	go func() { h.ended <- s.stay(ln, uint32(os.Getuid())) }()
	return h
}

func (h *home) over() {
	h.t.Helper()
	select {
	case err := <-h.ended:
		if err != nil {
			h.t.Error(err)
		}
	case <-time.After(20 * time.Second):
		h.t.Fatal("the runner did not end")
	}
}

// network is a connection that a test can cut.
type network struct {
	h    *home
	mu   sync.Mutex
	down bool
	now  net.Conn
}

func (n *network) dial(context.Context) (*pipe, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.down {
		return nil, errors.New("no network")
	}
	c, err := net.Dial("unix", n.h.socket)
	if err != nil {
		return nil, ErrNone
	}
	n.now = c
	return newPipe(c, c, c.Close), nil
}

func (n *network) set(up bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.down = !up
	if !up {
		_ = n.now.Close()
	}
}

func (h *home) join() (*Client, *network) {
	h.t.Helper()
	n := &network{h: h}
	c := newClient(someWorkspace)
	c.dial, c.gaps = n.dial, []time.Duration{10 * time.Millisecond}
	if err := c.join(ctx); err != nil {
		h.t.Fatal(err)
	}
	return c, n
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 1000 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("never happened: " + what)
}

// pretend adds an action whose tool the test plays.
func (h *home) pretend(id string, away time.Duration, text string) (finish func(reason string)) {
	h.t.Helper()
	a := &running{folder: filepath.Join(h.root, "1879048200"), away: away, tool: &Tool{Name: "nmap", Path: "/usr/bin/nmap"}}
	var why stopReason
	stopped := make(chan struct{})
	var once sync.Once
	a.cancel = func(err error) { once.Do(func() { errors.As(err, &why); close(stopped) }) }
	if err := os.Mkdir(a.folder, 0o700); err != nil {
		h.t.Fatal(err)
	}
	for name, content := range map[string]string{Stdout: text, Stderr: ""} {
		if err := os.WriteFile(filepath.Join(a.folder, name), []byte(content), 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
	h.mu.Lock()
	h.actions[id] = a
	h.wg.Add(1)
	h.mu.Unlock()
	if err := h.record(id, a); err != nil {
		h.t.Fatal(err)
	}
	var end sync.Once
	finish = func(reason string) {
		end.Do(func() {
			defer h.wg.Done()
			e := &End{Reason: reason, Output: map[string]Sums{}}
			for _, name := range []string{Stdout, Stderr} {
				e.Output[name], _ = measure(filepath.Join(a.folder, name))
			}
			h.finish(a, e)
			_ = h.record(id, a)
			_ = h.tell(Message{Type: "ended", Action: id, End: e})
		})
	}
	go func() { <-stopped; finish(string(why)) }()
	return finish
}

func TestAnActionOutlivesALostConnection(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	text := strings.Repeat("0123456789abcde\n", 20_000) // several pieces
	finish := h.pretend("a-1", usualAway, text)
	c, n := h.join()
	var changes []bool
	var mu sync.Mutex
	c.changed = func(up bool) { mu.Lock(); defer mu.Unlock(); changes = append(changes, up) }
	var out bytes.Buffer
	var tool Tool
	type result struct {
		end End
		err error
	}
	done := make(chan result, 1)
	go func() {
		end, err := c.Resume(ctx, "a-1", &out, io.Discard, func(t Tool) { tool = t })
		done <- result{end, err}
	}()
	n.set(false)
	until(t, "Rogue notices", func() bool { return !c.Up() })
	if _, err := c.Run(ctx, "a-2", bash("true"), io.Discard, io.Discard, nil); !errors.Is(err, ErrAway) {
		t.Errorf("something started without a connection: %v", err)
	}
	if err := c.Allow(ctx, Allow{}); !errors.Is(err, ErrAway) {
		t.Error(err)
	}
	finish(Exited) // while nobody listens
	n.set(true)
	got := <-done
	if got.err != nil || got.end.Reason != Exited || out.String() != text || tool.Name != "nmap" {
		t.Errorf("%+v, %v, %d of %d bytes, %+v", got.end, got.err, out.Len(), len(text), tool)
	}
	mu.Lock()
	if len(changes) != 2 || changes[0] || !changes[1] {
		t.Errorf("%v", changes)
	}
	mu.Unlock()
	if err := c.Delete("a-1"); err != nil {
		t.Error(err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	h.over() // it has nothing left to do
	if _, err := os.Stat(h.root); !errors.Is(err, os.ErrNotExist) {
		t.Error("the runner left its folder behind")
	}
}

func TestClosingRogueLeavesAToolRunning(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "w")
	h := staying(t, root, nil)
	finish := h.pretend("a-1", usualAway, "partial")
	c, _ := h.join()
	done := make(chan error, 1)
	go func() {
		_, err := c.Resume(ctx, "a-1", io.Discard, io.Discard, nil)
		done <- err
	}()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if err := <-done; !errors.Is(err, ErrLeft) {
		t.Errorf("%v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	select {
	case <-h.ended:
		t.Fatal("the runner ended with a tool running")
	default:
	}
	finish(Exited)
	h.over()

	// The next runner still has what nobody collected.
	h = staying(t, root, nil)
	c, _ = h.join()
	known, err := c.Known(ctx)
	if err != nil || len(known) != 1 || known[0].Action != "a-1" || known[0].End == nil {
		t.Fatalf("%+v, %v", known, err)
	}
	var out bytes.Buffer
	if end, err := c.Resume(ctx, "a-1", &out, io.Discard, nil); err != nil || end.Reason != Exited || out.String() != "partial" {
		t.Errorf("%+v, %v, %q", end, err, out.String())
	}
	if _, err := c.Run(ctx, "a-1", bash("true"), io.Discard, io.Discard, nil); err == nil {
		t.Error("the same action ran twice")
	}
	_ = c.Close()
	h.over()
}

func TestAToolStopsWhenRogueStaysAway(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	h.pretend("a-1", 1500*time.Millisecond, "partial")
	c, n := h.join()
	done := make(chan End, 1)
	go func() {
		end, _ := c.Resume(ctx, "a-1", io.Discard, io.Discard, nil)
		done <- end
	}()
	// A shorter drop does no harm, and starts the clock again.
	for range 2 {
		n.set(false)
		until(t, "Rogue notices", func() bool { return !c.Up() })
		time.Sleep(300 * time.Millisecond)
		n.set(true)
		until(t, "Rogue is back", c.Up)
		time.Sleep(600 * time.Millisecond)
	}
	select {
	case end := <-done:
		t.Fatalf("it was stopped: %+v", end)
	default:
	}
	n.set(false)
	time.Sleep(3 * time.Second)
	n.set(true)
	if end := <-done; end.Reason != Alone {
		t.Errorf("%+v", end)
	}
	_ = c.Close()
	h.over()
}

// The clocks are set back by hand, as if the time had passed.
func TestWhatEndsWhileRogueIsAway(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for name, c := range map[string]struct {
		away       time.Duration // allowed
		gone       time.Duration
		running    bool
		left, stop bool
		stops, end bool
	}{
		"just gone":              {away: usualAway, gone: time.Minute, running: true},
		"too long":               {away: usualAway, gone: 31 * time.Minute, running: true, stops: true},
		"may finish":             {away: 0, gone: 20 * time.Hour, running: true},
		"closed and idle":        {left: true, end: true},
		"closed, still running":  {away: usualAway, left: true, running: true},
		"dropped and idle":       {gone: time.Minute},
		"dropped long ago":       {gone: 31 * time.Minute, end: true},
		"stopped by a person":    {stop: true, end: true},
		"stopped, still running": {away: usualAway, stop: true, running: true},
	} {
		stopped := false
		s := &server{lostAt: now.Add(-c.gone), left: c.left, stopped: c.stop, actions: map[string]*running{}}
		if c.running {
			s.actions["a"] = &running{away: c.away, cancel: func(err error) { stopped = err == stopReason(Alone) }}
		}
		if end := s.over(now); end != c.end || stopped != c.stops {
			t.Errorf("%s: ends %v, stops the tool %v", name, end, stopped)
		}
	}
	// A computer that slept: only the clock on the wall went on.
	asleep := time.Now()
	if since(asleep, asleep.Round(0).Add(time.Hour)) < time.Hour {
		t.Error("the time asleep does not count")
	}
}

func TestARestartMarksWhatItCutOff(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "w")
	folder := filepath.Join(root, "1879048300")
	if err := errors.Join(os.MkdirAll(filepath.Join(folder, "home"), 0o700), os.MkdirAll(filepath.Join(root, "1879048301"), 0o700),
		os.WriteFile(filepath.Join(folder, Stdout), []byte("half"), 0o600),
		os.WriteFile(filepath.Join(folder, recordAs), []byte(`{"action":"a-7","tool":{"name":"nmap","path":"/usr/bin/nmap"}}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	h := staying(t, root, nil)
	c, _ := h.join()
	var out bytes.Buffer
	end, err := c.Resume(ctx, "a-7", &out, io.Discard, nil)
	if err != nil || end.Reason != Interrupted || out.String() != "half" || !end.MoreBlocked {
		t.Errorf("%+v, %v, %q", end, err, out.String())
	}
	if _, err := os.Stat(filepath.Join(root, "1879048301")); err == nil {
		t.Error("a folder without a record was kept")
	}
	if _, err := c.Resume(ctx, "a-8", io.Discard, io.Discard, nil); err == nil {
		t.Error("an unknown action was found")
	}
	_ = c.Close()
	h.over()
}

func TestOnlyTheRightPersonAndWorkspace(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	c := newClient("fedcba9876543210")
	c.dial = (&network{h: h}).dial
	if err := c.join(ctx); err == nil {
		t.Error("another workspace got in")
	}
	mine, _ := h.join()
	_ = mine.Close()
	h.over()

	dir, err := os.MkdirTemp("", "r")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := &server{workspace: someWorkspace, actions: map[string]*running{}}
	go s.accept(ln, uint32(os.Getuid())+1) // someone else's
	conn, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(`{"type":"stop"}` + "\n"))
	if n, err := conn.Read(make([]byte, 10)); err == nil {
		t.Errorf("another user got %d bytes", n)
	}
	if s.stopped {
		t.Error("another user stopped the tools")
	}
}

func TestANewConnectionReplacesAnOldOne(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	old, err := net.Dial("unix", h.socket)
	if err != nil {
		t.Fatal(err)
	}
	l := newLink(old, old)
	if err := l.send(Message{Type: "hello", Version: Version, Workspace: someWorkspace}); err != nil {
		t.Fatal(err)
	}
	if m, err := l.receive(); err != nil || m.Type != "hello" || m.Now.IsZero() {
		t.Fatalf("%+v, %v", m, err)
	}
	c, _ := h.join()
	if _, err := l.receive(); err == nil {
		t.Error("the old connection still works")
	}
	if _, err := c.Known(ctx); err != nil {
		t.Error(err)
	}
	_ = c.Close()
	h.over()
}

// slowLink says hello, and then takes its time.
type slowLink struct {
	io.Reader
	said, goOn chan struct{}
}

func (l slowLink) Write(p []byte) (int, error) {
	select {
	case <-l.said:
	default:
		close(l.said)
		<-l.goOn
	}
	return len(p), nil
}

func TestAnOldConnectionNeverReplacesANewOne(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	hello, err := json.Marshal(Message{Type: "hello", Version: Version, Workspace: someWorkspace})
	if err != nil {
		t.Fatal(err)
	}
	old := slowLink{strings.NewReader(string(hello) + "\n"), make(chan struct{}), make(chan struct{})}
	joined := make(chan struct{})
	go func() { h.server.join(newLink(old, old)); close(joined) }()
	<-old.said
	c, _ := h.join()
	if _, err := c.Known(ctx); err != nil {
		t.Fatal(err)
	}
	close(old.goOn)
	<-joined
	if _, err := c.Known(ctx); err != nil {
		t.Errorf("the old connection took over: %v", err)
	}
	_ = c.Close()
	h.over()
}

func TestTheEmergencyStop(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	h.pretend("a-1", 0, "partial")
	c, _ := h.join()
	done := make(chan End, 1)
	go func() {
		end, _ := c.Resume(ctx, "a-1", io.Discard, io.Discard, nil)
		done <- end
	}()
	var said bytes.Buffer
	if err := stopAll(filepath.Dir(h.socket), &said); err != nil || !strings.Contains(said.String(), "Stopped every tool") {
		t.Errorf("%q, %v", said.String(), err)
	}
	if end := <-done; end.Reason != Stopped {
		t.Errorf("%+v", end)
	}
	var refused *Error
	if _, err := c.Run(ctx, "a-2", bash("true"), io.Discard, io.Discard, nil); !errors.As(err, &refused) || refused.Code != "stopped" {
		t.Errorf("something started after the stop: %v", err)
	}
	_ = c.Close()
	h.over()
	said.Reset()
	if err := stopAll(filepath.Dir(h.socket), &said); err != nil || said.String() != "Nothing is running.\n" {
		t.Errorf("%q, %v", said.String(), err)
	}
}

func TestAQuietConnectionIsLost(t *testing.T) {
	t.Parallel()
	c := newClient(someWorkspace)
	c.silence, c.beat, c.gaps = 200*time.Millisecond, 50*time.Millisecond, []time.Duration{time.Hour}
	c.dial = func(context.Context) (*pipe, error) {
		a, b := net.Pipe()
		go func() { // says hello, and then takes and gives nothing
			l := newLink(b, b)
			_, _ = l.receive()
			_ = l.send(Message{Type: "hello", Version: Version})
		}()
		return newPipe(a, a, a.Close), nil
	}
	if err := c.join(ctx); err != nil {
		t.Fatal(err)
	}
	until(t, "Rogue notices", func() bool { return !c.Up() })
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	<-c.Gone()

	// The runner's side too, also when it is the one writing.
	a, b := net.Pipe()
	defer b.Close()
	p := patient{a, 50 * time.Millisecond}
	if _, err := p.Read(make([]byte, 1)); err == nil {
		t.Error("waited for ever")
	}
	if _, err := p.Write([]byte("x")); err == nil {
		t.Error("wrote to nobody")
	}
	if _, err := a.Write([]byte("x")); err == nil {
		t.Error("the connection stayed open after half a message")
	}
}

func TestTheRunnerIsGone(t *testing.T) {
	t.Parallel()
	h := staying(t, filepath.Join(t.TempDir(), "w"), nil)
	c, _ := h.join()
	h.quitting.Do(func() { close(h.quit) }) // the host shuts down
	h.over()
	select {
	case <-c.Gone():
	case <-time.After(10 * time.Second):
		t.Fatal("Rogue still waits for it")
	}
	if _, err := c.Known(ctx); err == nil {
		t.Error("a runner that is gone answered")
	}
}

// A list keeps its place even when Rogue was closed and counts from one again.
func TestANewRogueReplacesTheOldList(t *testing.T) {
	t.Parallel()
	g := &fakeGate{lost: make(chan struct{})}
	h := staying(t, filepath.Join(t.TempDir(), "w"), func(s *server) { s.gate = g })
	h.pretend("a-1", 0, "")
	c, _ := h.join()
	for n := int64(1); n < 5; n++ {
		if err := c.Allow(ctx, Allow{Number: n}); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.Close()
	c, _ = h.join()
	if err := c.Allow(ctx, Allow{Number: 1}); err != nil {
		t.Fatal(err)
	}
	if len(g.allowed) != 5 {
		t.Errorf("%d lists were loaded", len(g.allowed))
	}
	h.stopEverything()
	_ = c.Close()
	h.over()
}

func TestTheMarker(t *testing.T) {
	t.Parallel()
	in := strings.NewReader("Welcome!\nrogue-runner maybe\nrogue-runner ready\n{\"type\"")
	ok, err := awaitMarker(in)
	rest, _ := io.ReadAll(in)
	if !ok || err != nil || string(rest) != `{"type"` {
		t.Errorf("%v, %v, %q", ok, err, rest)
	}
	if ok, err := awaitMarker(strings.NewReader("hi\nrogue-runner none\n")); ok || err != nil {
		t.Errorf("%v, %v", ok, err)
	}
	for _, text := range []string{"", "Permission denied", strings.Repeat("x", 70<<10)} {
		if _, err := awaitMarker(strings.NewReader(text)); err == nil {
			t.Errorf("accepted %.20q", text)
		}
	}
}

func TestTheClockOfTheHostCounts(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	got := make(chan Start, 1)
	go func() {
		l := newLink(b, b)
		_, _ = l.receive()
		_ = l.send(Message{Type: "hello", Version: Version, Now: time.Now().Add(time.Hour)})
		m, _ := l.receive()
		got <- *m.Start
		_ = b.Close()
	}()
	c, err := connect(ctx, a, a, a.Close)
	if err != nil {
		t.Fatal(err)
	}
	st := bash("true")
	st.EndsAt = time.Now().Add(time.Minute)
	_, _ = c.Run(ctx, "a", st, io.Discard, io.Discard, nil)
	if d := time.Until((<-got).EndsAt); d < 60*time.Minute || d > 62*time.Minute {
		t.Errorf("ends in %s", d)
	}
}
