package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

// world is a proxy, a helper and a target, with the made-up network between them.
type world struct {
	*Proxy
	t       *testing.T
	target  net.Listener
	mu      sync.Mutex
	rule    func(To) error
	names   map[string]string // what the tools host's name server says
	dialled []string
	reports []Report
	cut     func() // the connection to the tools host
	serve   func(net.Conn)
}

var errScope = errors.New("not in scope")

func newWorld(t *testing.T) *world {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, target: ln, names: map[string]string{"app.acme.test": "192.0.2.5"}}
	w.rule = func(to To) error {
		if to.Host == "app.acme.test" && (!to.Addr.IsValid() || to.Addr == netip.MustParseAddr("192.0.2.5")) || to.Addr == netip.MustParseAddr("192.0.2.5") && to.Host == "" {
			return nil
		}
		return errScope
	}
	w.serve = func(c net.Conn) { _, _ = io.Copy(c, c); _ = c.Close() } // repeats what it gets
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			w.mu.Lock()
			f := w.serve
			w.mu.Unlock()
			go f(c)
		}
	}()
	w.Proxy, err = Listen(Options{
		Check: func(_ context.Context, to To) error { w.mu.Lock(); defer w.mu.Unlock(); return w.rule(to) },
		Report: func(r Report) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.reports = append(w.reports, r)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); _ = ln.Close() })
	w.join()
	return w
}

// at looks like a connection to another address.
type at struct {
	*net.TCPConn
	to netip.AddrPort
}

func (a at) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(a.to) }

func (w *world) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	w.mu.Lock()
	w.dialled = append(w.dialled, net.JoinHostPort(host, strconv.Itoa(int(port))))
	if to, ok := w.names[host]; ok {
		host = to
	}
	w.mu.Unlock()
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", w.target.Addr().String())
	if err != nil {
		return nil, err
	}
	return at{c.(*net.TCPConn), netip.AddrPortFrom(addr, port)}, nil
}

type both struct {
	io.Reader
	io.Writer
	end func()
}

func (b both) Close() error { b.end(); return nil }

// join connects the proxy to a new helper.
func (w *world) join() {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	cut := func() { _, _, _, _ = r1.Close(), w1.Close(), r2.Close(), w2.Close() }
	go func() { _ = Help(r1, w2, w.dial); cut() }()
	w.cut = cut
	w.Use(both{r2, w1, cut})
}

func (w *world) went() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.dialled)
}

func (w *world) set(rule func(To) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rule = rule
}

func (w *world) raw() net.Conn {
	w.t.Helper()
	c, err := net.Dial("tcp4", w.Address().String())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func hello(user, word string) []byte {
	return slices.Concat([]byte{5, 1, 2, 1, byte(len(user))}, []byte(user), []byte{byte(len(word))}, []byte(word))
}

func want(kind byte, address string, port uint16) []byte {
	b := []byte{5, connect, 0, kind}
	if kind == 3 {
		b = append(b, byte(len(address)))
	}
	return append(append(b, address...), byte(port>>8), byte(port))
}

func name(s string) []byte { return want(3, s, 443) }

func address(s string) []byte {
	a := netip.MustParseAddr(s)
	kind := byte(1)
	if a.Is6() {
		kind = 4
	}
	return want(kind, string(a.AsSlice()), 443)
}

// ask connects with the right login, and returns the answer to a request.
func (w *world) ask(request []byte) (net.Conn, byte) {
	w.t.Helper()
	c := w.raw()
	_, _ = c.Write(append(hello(w.Login()), request...))
	var got [14]byte
	if _, err := io.ReadFull(c, got[:]); err != nil {
		w.t.Fatalf("no answer: %v", err)
	}
	if !bytes.Equal(got[:5], []byte{5, 2, 1, 0, 5}) {
		w.t.Fatalf("greeted with %v", got)
	}
	return c, got[5]
}

func TestAConnectionThroughTheToolsHost(t *testing.T) {
	w := newWorld(t)
	if a := w.Address(); a.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("listens at %s", a)
	}
	c, code := w.ask(name("app.acme.test"))
	if code != itWorked {
		t.Fatalf("refused with %d: %v", code, w.reports)
	}
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(c); string(got) != "hi" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	if got := w.went(); !slices.Equal(got, []string{"app.acme.test:443"}) {
		t.Errorf("the name was not looked up on the tools host: %q", got)
	}
}

func TestOnlyWithTheLogin(t *testing.T) {
	w := newWorld(t)
	user, word := w.Login()
	other := newWorld(t)
	if u, p := other.Login(); u == user || p == word || len(word) < 20 {
		t.Error("the login is not random")
	}
	request := name("app.acme.test")
	for what, sent := range map[string][]byte{
		"no login":          append([]byte{5, 1, 0}, request...),
		"only GSSAPI":       append([]byte{5, 1, 1}, request...),
		"no method":         append([]byte{5, 0}, request...),
		"a wrong password":  append(hello(user, word+"x"), request...),
		"a wrong name":      append(hello("x", word), request...),
		"an empty login":    append(hello("", ""), request...),
		"swapped":           append(hello(word, user), request...),
		"SOCKS4":            {4, 1, 1, 187, 192, 0, 2, 5, 0},
		"a plain request":   []byte("CONNECT app.acme.test:443 HTTP/1.1\r\n\r\n"),
		"the login ignored": slices.Concat([]byte{5, 2, 0, 2}, request),
	} {
		c := w.raw()
		_, _ = c.Write(sent)
		_ = c.(*net.TCPConn).CloseWrite()
		got, _ := io.ReadAll(c)
		if len(got) > 4 {
			t.Errorf("%s: answered %v", what, got)
		}
	}
	if got := w.went(); len(got) > 0 {
		t.Errorf("reached %q", got)
	}
}

func TestOnlyConnections(t *testing.T) {
	w := newWorld(t)
	for _, command := range []byte{0, 2, 3, 9} {
		r := name("app.acme.test")
		r[1] = command
		if _, code := w.ask(r); code != noCommand {
			t.Errorf("command %d: %d", command, code)
		}
	}
	if _, code := w.ask(want(9, "x", 1)); code != noAddressing {
		t.Errorf("an unknown kind of address: %d", code)
	}
	if got := w.went(); len(got) > 0 {
		t.Errorf("reached %q", got)
	}
}

// Whatever is refused here never gets as far as the tools host.
func TestWhatIsNotAllowedStaysHere(t *testing.T) {
	w := newWorld(t)
	for _, r := range [][]byte{
		name("other.acme.test"), name("app.acme.test.evil.test"), name("192.0.2.6"), name("3221225990"), name("0xc0000206"), name("012.0.0.10"),
		name("::ffff:192.0.2.6"), name("app.acme.test/x"), name("app.acme.test\x00.x"), name("user@app.acme.test"), name(""), name("[::1]"),
		name("аpp.acme.test"), name("127.1"), name("localhost"), address("192.0.2.6"), address("::1"), address("169.254.169.254"),
		address("::ffff:192.0.2.6"), want(3, "app.acme.test", 0),
	} {
		if _, code := w.ask(r); code != notAllowed {
			t.Errorf("%q: %d", r, code)
		}
	}
	if got := w.went(); len(got) > 0 {
		t.Errorf("reached %q", got)
	}
	for _, r := range [][]byte{name("192.0.2.5"), name("3221225989"), name("0xc0000205"), name("::ffff:192.0.2.5"), address("::ffff:192.0.2.5"), address("192.0.2.5"), name("APP.acme.test.")} {
		if _, code := w.ask(r); code != itWorked {
			t.Errorf("%q: %d", r, code)
		}
	}
	for _, to := range w.went() {
		if to != "192.0.2.5:443" && to != "app.acme.test:443" {
			t.Errorf("not tidied: %q", to)
		}
	}
}

func TestANameThatMovedIsRefused(t *testing.T) {
	w := newWorld(t)
	w.names["app.acme.test"] = "192.0.2.9"
	got := make(chan []byte, 1)
	w.serve = func(c net.Conn) { b, _ := io.ReadAll(c); got <- b }
	c, code := w.ask(name("app.acme.test"))
	if code != notAllowed {
		t.Errorf("answered %d", code)
	}
	_, _ = c.Write([]byte("secret"))
	if b := <-got; len(b) > 0 {
		t.Errorf("the wrong machine got %q", b)
	}
}

func TestNothingPassesWithoutTheToolsHost(t *testing.T) {
	w := newWorld(t)
	open, code := w.ask(name("app.acme.test"))
	if code != itWorked {
		t.Fatal(code)
	}
	w.cut()
	if _, err := io.ReadAll(open); errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
	until(t, func() bool { return !w.Up() && w.Open() == 0 })
	if _, code := w.ask(name("app.acme.test")); code != itFailed {
		t.Errorf("answered %d", code)
	}
	if n := len(w.went()); n != 1 {
		t.Errorf("%d connections", n)
	}
	w.join()
	if _, code := w.ask(name("app.acme.test")); code != itWorked {
		t.Errorf("not back: %d", code)
	}
}

func until(t *testing.T, ok func() bool) {
	t.Helper()
	for range 1000 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("this never happened")
}

func TestASmallerScopeEndsADownload(t *testing.T) {
	w := newWorld(t)
	w.serve = func(c net.Conn) {
		for {
			if _, err := c.Write(make([]byte, 1000)); err != nil {
				return
			}
		}
	}
	gone, _ := w.ask(name("app.acme.test"))
	stays, _ := w.ask(address("192.0.2.5"))
	_, _ = io.ReadFull(gone, make([]byte, 5000))
	rule := func(to To) error {
		if to.Host != "" {
			return errScope
		}
		return nil
	}
	w.set(rule)
	if n := w.Review(rule); n != 1 {
		t.Errorf("closed %d", n)
	}
	if n, err := io.Copy(io.Discard, gone); err != nil && !strings.Contains(err.Error(), "reset") {
		t.Errorf("after %d bytes: %v", n, err)
	}
	if _, err := io.ReadFull(stays, make([]byte, 5*window)); err != nil {
		t.Errorf("the other one: %v", err)
	}
}

// A program that reads nothing keeps its own connection waiting, and no other.
func TestASlowReaderHoldsUpOnlyItself(t *testing.T) {
	w := newWorld(t)
	var sent sync.Map
	w.serve = func(c net.Conn) {
		b, _ := io.ReadAll(io.LimitReader(c, 1))
		if string(b) != "x" {
			_, _ = c.Write(b)
			_ = c.Close()
			return
		}
		n := 0
		for {
			m, err := c.Write(make([]byte, 64<<10))
			n += m
			sent.Store(c, n)
			if err != nil {
				return
			}
		}
	}
	for range 5 {
		c, _ := w.ask(name("app.acme.test"))
		_, _ = c.Write([]byte("x"))
	}
	time.Sleep(300 * time.Millisecond)
	for range 20 {
		c, code := w.ask(name("app.acme.test"))
		_, _ = c.Write([]byte("y"))
		if got, err := io.ReadAll(c); code != itWorked || string(got) != "y" || err != nil {
			t.Fatalf("%d, %q, %v", code, got, err)
		}
	}
	w.Proxy.mu.Lock()
	m := w.way
	w.Proxy.mu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.streams {
		if len(s.in) > window {
			t.Errorf("%d bytes wait here", len(s.in))
		}
	}
}

func TestManyConnections(t *testing.T) {
	w := newWorld(t)
	var all []net.Conn
	for range maxStreams {
		c, code := w.ask(name("app.acme.test"))
		if code != itWorked {
			t.Fatal(code)
		}
		all = append(all, c)
	}
	c := w.raw()
	_, _ = c.Write(hello(w.Login()))
	if got, _ := io.ReadAll(c); len(got) > 0 {
		t.Errorf("one more got %v", got)
	}
	var wg sync.WaitGroup
	for i, c := range all {
		wg.Go(func() {
			text := strings.Repeat(strconv.Itoa(i), 50_000)
			go func() { _, _ = io.WriteString(c, text); _ = c.(*net.TCPConn).CloseWrite() }()
			if got, err := io.ReadAll(c); string(got) != text || err != nil {
				t.Errorf("%d: %d bytes, %v", i, len(got), err)
			}
		})
	}
	wg.Wait()
	until(t, func() bool { return w.Open() == 0 })
	if _, code := w.ask(name("app.acme.test")); code != itWorked {
		t.Errorf("no room again: %d", code)
	}
}

func TestWatch(t *testing.T) {
	w := newWorld(t)
	seen := func(x *Watch) bool {
		select {
		case <-x.Seen():
			return true
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}
	to := To{Host: "app.acme.test", Port: 443}
	first := w.Watch(to)
	c, _ := w.ask(name("app.acme.test"))
	if !seen(first) {
		t.Error("a new connection was not seen")
	}
	again, elsewhere := w.Watch(to), w.Watch(To{Host: "app.acme.test", Port: 80})
	if seen(again) {
		t.Error("nothing was sent")
	}
	_, _ = c.Write([]byte("more"))
	if !seen(again) {
		t.Error("what an open connection sent was not seen")
	}
	if seen(elsewhere) {
		t.Error("another port counts too")
	}
	none := w.Watch(To{Host: "no.acme.test", Port: 443})
	w.ask(name("no.acme.test"))
	if !seen(none) {
		t.Error("a refused connection was not seen")
	}
}

func TestReports(t *testing.T) {
	w := newWorld(t)
	w.ask(name("app.acme.test"))
	w.ask(name("no.acme.test"))
	w.names["app.acme.test"] = "nowhere"
	w.ask(name("app.acme.test"))
	w.Close()
	var got []string
	for _, r := range w.reports {
		text := r.To.String()
		if r.Problem != nil {
			text += ": " + r.Problem.Error()
		}
		if r.Refused {
			text += ", refused"
		}
		got = append(got, text)
	}
	if !slices.Equal(got, []string{"app.acme.test:443", "no.acme.test:443: not in scope, refused", "app.acme.test:443: " + ErrName.Error()}) {
		t.Errorf("%q", got)
	}
}

func TestClose(t *testing.T) {
	w := newWorld(t)
	c, _ := w.ask(name("app.acme.test"))
	knock := w.raw()
	w.Close()
	for _, c := range []net.Conn{c, knock} {
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("still open")
		}
	}
	if _, err := net.Dial("tcp4", w.Address().String()); err == nil {
		t.Error("still listens")
	}
	w.join() // too late
	if w.Up() {
		t.Error("a closed proxy got a way")
	}
}

func frame(kind byte, id byte, body ...byte) []byte {
	return append([]byte{kind, 0, 0, 0, id, 0, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

// The helper trusts nobody either, and stops at the first odd frame.
func TestHostileFramesEndTheHelper(t *testing.T) {
	open := func(id byte) []byte { return frame(opening, id, append([]byte{1, 187}, "192.0.2.5"...)...) }
	full := frame(data, 1, make([]byte, piece)...)
	many := []byte{}
	for i := range maxStreams + 1 {
		f := open(0)
		f[3], f[4] = byte((i+1)>>8), byte(i+1)
		many = append(many, f...)
	}
	for what, sent := range map[string][]byte{
		"an unknown kind":     slices.Concat(open(1), frame('?', 1)),
		"a stream never made": frame(data, 7, 1),
		"stream zero":         open(0),
		"a number again":      slices.Concat(open(2), open(2)),
		"an older number":     slices.Concat(open(2), open(1)),
		"an answer":           slices.Concat(open(1), frame(opened, 1)),
		"nowhere to go":       frame(opening, 1, 1),
		"a long name":         frame(opening, 1, make([]byte, maxOpening+1)...),
		"a huge frame":        {data, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff},
		"empty data":          slices.Concat(open(1), frame(data, 1)),
		"more than allowed":   slices.Concat(open(1), bytes.Repeat(full, window/piece+1)),
		"too much credit":     slices.Concat(open(1), frame(more, 1, 0xff, 0xff, 0xff, 0xff)),
		"odd credit":          slices.Concat(open(1), frame(more, 1, 1)),
		"data after the end":  slices.Concat(open(1), frame(ending, 1), frame(data, 1, 1)),
		"too many":            many,
		"cut off":             open(1)[:12],
	} {
		block := func(ctx context.Context, _ string, _ uint16) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
		if err := Help(bytes.NewReader(sent), io.Discard, block); err == nil {
			t.Errorf("%s: it carried on", what)
		}
	}
}

func FuzzFrames(f *testing.F) {
	f.Add(frame(opening, 1, append([]byte{1, 187}, "192.0.2.5"...)...))
	f.Add(slices.Concat(frame(opening, 1, 0, 80, 'x'), frame(data, 1, 1, 2), frame(ending, 1), frame(reset, 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		none := func(context.Context, string, uint16) (net.Conn, error) { return nil, ErrRefused }
		_ = Help(bytes.NewReader(b), io.Discard, none)
		m := newMux(io.Discard)
		_ = m.run(bytes.NewReader(b))
	})
}

func FuzzRequest(f *testing.F) {
	f.Add(name("app.acme.test"))
	f.Add(address("::1"))
	f.Fuzz(func(t *testing.T, b []byte) {
		to, _, err := readRequest(bytes.NewReader(b))
		if err == nil && (to.Port == 0 || (to.Host == "") == !to.Addr.IsValid() || to.Addr.Is4In6()) {
			t.Errorf("%+v", to)
		}
	})
}
