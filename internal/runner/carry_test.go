package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/scope"
)

// helping runs the proxy's helper inside the test, where the runner would start a
// process of its own.
func helping(dial proxy.Dial) func(context.Context, *carrier) {
	return func(ctx context.Context, c *carrier) {
		r1, w1 := io.Pipe()
		r2, w2 := io.Pipe()
		go c.give(w1)
		go func() { _ = proxy.Help(r1, w2, dial); _ = w2.Close() }()
		stop := context.AfterFunc(ctx, func() { c.end(); _ = r1.Close(); _ = r2.Close() })
		defer stop()
		c.take(r2)
		c.end()
		_ = r1.Close()
	}
}

// echo is a target that repeats what it gets, or sends without end.
func echo(t *testing.T) proxy.Dial {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				first := make([]byte, 1)
				if _, err := io.ReadFull(c, first); err == nil && first[0] == '!' {
					for err == nil {
						_, err = c.Write(make([]byte, 32<<10))
					}
					return
				}
				_, _ = c.Write(first)
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return func(ctx context.Context, _ string, _ uint16) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	}
}

func proxyStart() Start {
	return Start{TimeLimit: time.Hour, Rate: 50, Allow: &Allow{Number: 1, Scope: scope.Gateway{}}}
}

func withHelper(t *testing.T, g *fakeGate) func(*server) {
	dial := echo(t)
	return func(s *server) { s.gate, s.help = g, helping(dial) }
}

// through is a proxy whose traffic leaves through a tunnel.
func through(t *testing.T, tunnel Way) *proxy.Proxy {
	t.Helper()
	p, err := proxy.Listen(proxy.Options{Check: func(context.Context, proxy.To) error { return nil }, Report: func(proxy.Report) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.Use(tunnel)
	return p
}

func dialSocks(t *testing.T, p *proxy.Proxy) net.Conn {
	t.Helper()
	c, code := socksTo(t, p, "127.0.0.1", 80)
	if code != 0 {
		t.Fatalf("answered %d", code)
	}
	return c
}

// socksTo asks for a connection to a name or an address, and returns the answer.
func socksTo(t *testing.T, p *proxy.Proxy, host string, port byte) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp4", p.Address().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	user, word := p.Login()
	b := append([]byte{5, 1, 2, 1, byte(len(user))}, user...)
	b = append(append(b, byte(len(word))), word...)
	b = append(append(b, 5, 1, 0, 3, byte(len(host))), host...)
	_, _ = c.Write(append(b, 0, port))
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var got [14]byte
	if _, err := io.ReadFull(c, got[:]); err != nil {
		t.Fatalf("%v, %v", got, err)
	}
	return c, got[5]
}

func ended(t *testing.T, tunnel Way) (End, error) {
	t.Helper()
	select {
	case <-tunnel.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("the proxy did not end")
	}
	return tunnel.End()
}

func TestTheProxyGoesThroughTheRunner(t *testing.T) {
	h := staying(t, t.TempDir(), withHelper(t, &fakeGate{lost: make(chan struct{})}))
	c, _ := h.join()
	tunnel, err := c.Proxy(ctx, "proxy-1", proxyStart())
	if err != nil {
		t.Fatal(err)
	}
	p := through(t, tunnel)
	text := bytes.Repeat([]byte("0123456789abcde\n"), 200_000)
	for range 2 {
		conn := dialSocks(t, p)
		go func() { _, _ = conn.Write(text); _ = conn.(*net.TCPConn).CloseWrite() }()
		if got, err := io.ReadAll(conn); !bytes.Equal(got, text) || err != nil {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
	}
	if _, err := c.Proxy(ctx, "proxy-2", proxyStart()); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("a second one: %v", err)
	}
	if known, err := c.Known(ctx); err != nil || len(known) > 0 {
		t.Errorf("listed as a tool: %v, %v", known, err)
	}
	if err := tunnel.Close(); err != nil {
		t.Error(err)
	}
	if end, err := ended(t, tunnel); err != nil || end.Reason != Cancelled {
		t.Errorf("%+v, %v", end, err)
	}
	until(t, "nothing left", func() bool { left, _ := os.ReadDir(h.root); return len(left) == 0 })
	if again, err := c.Proxy(ctx, "proxy-3", proxyStart()); err != nil {
		t.Errorf("not again: %v", err)
	} else {
		_ = again.Close()
	}
	_ = c.Close()
	h.over()
}

// Nobody can start the helper as something else, or without the gateway.
func TestTheProxyIsRefused(t *testing.T) {
	h := staying(t, t.TempDir(), withHelper(t, &fakeGate{lost: make(chan struct{})}))
	c, _ := h.join()
	for what, change := range map[string]func(*Start){
		"a command":      func(s *Start) { s.Argv = []string{"bash"} },
		"a file":         func(s *Start) { s.Files = map[string][]byte{"x": nil} },
		"a variable":     func(s *Start) { s.Env = map[string]string{"A": "b"} },
		"raw sockets":    func(s *Start) { s.RawSockets = true },
		"no gateway":     func(s *Start) { s.Unprotected = true },
		"no list":        func(s *Start) { s.Allow = nil },
		"no limit":       func(s *Start) { s.TimeLimit = 0 },
		"too fast":       func(s *Start) { s.Rate = maxRate + 1 },
		"after the time": func(s *Start) { s.EndsAt = time.Now().Add(-time.Second) },
	} {
		st := proxyStart()
		change(&st)
		if _, err := c.Proxy(ctx, "proxy-1", st); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	_ = c.Close()
	h.over()
	h = staying(t, t.TempDir(), func(s *server) { s.noGate, s.help = "no rights", helping(echo(t)) })
	c, _ = h.join()
	if _, err := c.Proxy(ctx, "proxy-1", proxyStart()); err == nil || !strings.Contains(err.Error(), "never runs without the gateway") {
		t.Errorf("without the gateway: %v", err)
	}
	_ = c.Close()
	h.over()
}

func TestWhatEndsTheProxy(t *testing.T) {
	for what, x := range map[string]struct {
		end    func(h *home, n *network, g *fakeGate)
		change func(*Start)
		reason string
		err    error
	}{
		"the connection is lost": {end: func(_ *home, n *network, _ *fakeGate) { n.set(false) }, err: ErrAway},
		"the gateway is lost":    {end: func(_ *home, _ *network, g *fakeGate) { close(g.lost) }, reason: NoGateway},
		"the emergency stop":     {end: func(h *home, _ *network, _ *fakeGate) { h.stopEverything() }, reason: Stopped},
		"the time is over": {end: func(*home, *network, *fakeGate) {}, reason: TimedOut,
			change: func(s *Start) { s.EndsAt = time.Now().Add(1500 * time.Millisecond) }},
		"the time limit": {end: func(*home, *network, *fakeGate) {}, reason: TimedOut, change: func(s *Start) { s.TimeLimit = time.Second }},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			g := &fakeGate{lost: make(chan struct{})}
			h := staying(t, t.TempDir(), withHelper(t, g))
			c, n := h.join()
			st := proxyStart()
			if x.change != nil {
				x.change(&st)
			}
			tunnel, err := c.Proxy(ctx, "proxy-1", st)
			if err != nil {
				t.Fatal(err)
			}
			conn := dialSocks(t, through(t, tunnel))
			_, _ = conn.Write([]byte("!"))
			x.end(h, n, g)
			end, err := ended(t, tunnel)
			if end.Reason != x.reason || !errors.Is(err, x.err) {
				t.Errorf("%+v, %v", end, err)
			}
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("the download goes on")
			}
			// Also on the tools host, where it matters.
			until(t, "the helper ended", func() bool { h.mu.Lock(); defer h.mu.Unlock(); return len(h.actions) == 0 })
			n.set(true)
			until(t, "connected again", c.Up)
			_ = c.Close()
			h.over()
		})
	}
}

func TestTheProxyEndsWithTheVPN(t *testing.T) {
	d := &drive{}
	dial := echo(t)
	h := staying(t, t.TempDir(), func(s *server) {
		s.gate, s.vpn.drive, s.help = &fakeGate{lost: make(chan struct{})}, d.run, helping(dial)
	})
	c, _ := h.join()
	st := proxyStart()
	st.Allow.Scope.OnlyVPN = true
	if _, err := c.Proxy(ctx, "proxy-1", st); err == nil || !strings.Contains(err.Error(), "VPN") {
		t.Errorf("started without the VPN: %v", err)
	}
	if err := c.Connect(someVPN(t)); err != nil {
		t.Fatal(err)
	}
	until(t, "dialling", func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.say != nil })
	d.is(VPNUp)
	tunnel, err := c.Proxy(ctx, "proxy-1", st)
	if err != nil {
		t.Fatal(err)
	}
	d.is(VPNRetrying)
	if end, err := ended(t, tunnel); end.Reason != NoVPN || err != nil {
		t.Errorf("%+v, %v", end, err)
	}
	_ = c.Close()
	h.over()
}

// slowly is a connection that carries little.
type slowly struct{ io.Writer }

func (s slowly) Write(p []byte) (int, error) {
	time.Sleep(time.Duration(len(p)) * time.Second / (4 << 20)) // 4 MB a second
	return s.Writer.Write(p)
}

// Downloads through the proxy never keep a scan's messages waiting for long.
func TestDownloadsHoldUpNoTool(t *testing.T) {
	h := staying(t, t.TempDir(), withHelper(t, &fakeGate{lost: make(chan struct{})}))
	n := &network{h: h}
	c := newClient(someWorkspace)
	c.gaps = []time.Duration{10 * time.Millisecond}
	c.dial = func(ctx context.Context) (*pipe, error) {
		near, far := net.Pipe()
		p, err := n.dial(ctx)
		if err != nil {
			return nil, err
		}
		conn := n.now
		go func() { _, _ = io.Copy(slowly{far}, conn); _ = far.Close() }()
		go func() { _, _ = io.Copy(conn, far); _ = conn.Close() }()
		return newPipe(near, near, func() error { _ = near.Close(); return p.closer() }), nil
	}
	if err := c.join(ctx); err != nil {
		t.Fatal(err)
	}
	tunnel, err := c.Proxy(ctx, "proxy-1", proxyStart())
	if err != nil {
		t.Fatal(err)
	}
	p, tun := through(t, tunnel), tunnel.(*Tunnel)
	for i := range 6 {
		conn := dialSocks(t, p)
		_, _ = conn.Write([]byte("!"))
		if i%2 == 0 { // the others read nothing at all
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		}
	}
	time.Sleep(300 * time.Millisecond)
	for range 10 {
		begin := time.Now()
		if _, err := c.Known(ctx); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(begin); took > 3*time.Second {
			t.Errorf("an answer took %s", took)
		}
	}
	tun.mu.Lock()
	if len(tun.in) > carried {
		t.Errorf("%d bytes wait here", len(tun.in))
	}
	tun.mu.Unlock()
	if !c.Up() {
		t.Error("the connection was lost")
	}
	_ = c.Close()
	h.over()
}

// A Rogue that does not keep to the limits loses its proxy, and nothing else.
func TestHostileProxyMessages(t *testing.T) {
	list := `"allow":{"number":1,"scope":{"Allow":null,"Block":null,"Alone":null}}`
	start := `{"type":"proxy_start","action":"p","start":{"argv":null,"time_limit":1000000000,"unprotected":false,` + list + `}}` + "\n"
	piece := fmt.Sprintf(`{"type":"proxy_data","action":"p","data":%q}`, base64.StdEncoding.EncodeToString(make([]byte, 60_000))) + "\n"
	for what, sent := range map[string]string{
		"too much data": strings.Repeat(piece, 6),
		"odd credit":    `{"type":"proxy_more","action":"p","count":-5}` + "\n",
		"huge credit":   `{"type":"proxy_more","action":"p","count":99999999}` + "\n",
	} {
		r, w := io.Pipe()
		out, in := io.Pipe()
		s := idle(t, "", nil)
		s.link, s.gate = newLink(r, in), &fakeGate{lost: make(chan struct{})}
		s.help = func(ctx context.Context, _ *carrier) { <-ctx.Done() } // it takes nothing
		served := make(chan error, 1)
		go func() { served <- s.serve(); _ = in.Close() }()
		go func() { _, _ = io.WriteString(w, hello+start+sent) }()
		answers := newLink(out, nil)
		for {
			m, err := answers.receive()
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if m.Type == "ended" {
				if m.End.Reason != BrokeRules {
					t.Errorf("%s: %+v", what, m.End)
				}
				break
			}
		}
		go func() { _, _ = io.WriteString(w, `{"type":"status"}`+"\n"+piece); _ = w.Close() }()
		if m, err := answers.receive(); err != nil || m.Type != "status" {
			t.Errorf("%s: then %+v, %v", what, m, err)
		}
		if err := <-served; err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// The proxy leaves no output, so none can be asked for.
func TestTheProxyIsNoTool(t *testing.T) {
	h := staying(t, t.TempDir(), withHelper(t, &fakeGate{lost: make(chan struct{})}))
	c, _ := h.join()
	if _, err := c.Proxy(ctx, "proxy-1", proxyStart()); err != nil {
		t.Fatal(err)
	}
	for _, m := range []Message{{Type: "follow"}, {Type: "fetch", Stream: Stdout}, {Type: "delete"}} {
		m.Action = "proxy-1"
		var out bytes.Buffer
		h.linking.Lock()
		was := h.link
		h.link = newLink(nil, &out)
		h.linking.Unlock()
		_ = map[string]func() error{"follow": func() error { return h.follow("proxy-1") }, "fetch": func() error { return h.fetch(m) }, "delete": func() error { return h.delete("proxy-1") }}[m.Type]()
		h.linking.Lock()
		h.link = was
		h.linking.Unlock()
		if !strings.Contains(out.String(), "unknown_action") {
			t.Errorf("%s: %s", m.Type, out.String())
		}
	}
	_ = c.Close()
	h.over()
}

// And a tools host that was taken over cannot fill Rogue's memory.
func TestTheRunnerSendsTooMuch(t *testing.T) {
	c := newClient("")
	var sent bytes.Buffer
	c.pipe = newPipe(strings.NewReader(""), &sent, func() error { return nil })
	tunnel := &Tunnel{c: c, id: "p", done: make(chan struct{}), room: carried, credit: carried}
	tunnel.changed = newCarrier("", nil).changed
	c.tunnels["p"] = tunnel
	for range 10 {
		c.hand(Message{Type: "proxy_data", Action: "p", Data: make([]byte, 60_000)})
	}
	if len(tunnel.in) > carried || !tunnel.over {
		t.Errorf("%d bytes kept, over: %v", len(tunnel.in), tunnel.over)
	}
	// The helper must end too, or no new one can take its place.
	for range 2 {
		if err := tunnel.Close(); err != nil {
			t.Error(err)
		}
	}
	if got := strings.Count(sent.String(), `"type":"cancel"`); got != 1 {
		t.Errorf("asked the runner %d times to stop the helper: %s", got, sent.String())
	}
	c.hand(Message{Type: "proxy_data", Action: "unknown", Data: []byte("x")})
}
