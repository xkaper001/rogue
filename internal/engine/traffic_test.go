package engine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/servers"
)

// carriers is the part of a made-up runner that carries the traffic proxy. Its
// helper reaches an echo, whatever it was asked for.
type carriers struct {
	mu      sync.Mutex
	starts  []runner.Start
	ways    []*fakeWay
	dialled []string
	refuse  []error // what the next starts answer
	names   map[string]string
}

type fakeWay struct {
	io.Reader
	io.Writer
	once sync.Once
	done chan struct{}
	stop func()
	end  runner.End
	err  error
}

func (w *fakeWay) finish(end runner.End, err error) {
	w.once.Do(func() { w.end, w.err = end, err; w.stop(); close(w.done) })
}
func (w *fakeWay) Close() error             { w.finish(runner.End{Reason: runner.Cancelled}, nil); return nil }
func (w *fakeWay) Done() <-chan struct{}    { return w.done }
func (w *fakeWay) End() (runner.End, error) { return w.end, w.err }

// landed says where a connection arrived.
type landed struct {
	net.Conn
	at netip.AddrPort
}

func (l landed) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(l.at) }

func (f *carriers) dial(_ context.Context, host string, port uint16) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dialled = append(f.dialled, net.JoinHostPort(host, "")+itoa(port))
	at, err := netip.ParseAddr(host)
	if err != nil {
		if at, err = netip.ParseAddr(f.names[host]); err != nil {
			return nil, errors.New("no such name")
		}
	}
	near, far := net.Pipe()
	go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
	return landed{near, netip.AddrPortFrom(at, port)}, nil
}

func itoa(n uint16) string { return netip.AddrPortFrom(netip.IPv4Unspecified(), n).String()[8:] }

func (f *carriers) Proxy(_ context.Context, id string, st runner.Start) (runner.Way, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(id, "proxy-") {
		return nil, errors.New("a strange number")
	}
	f.starts = append(f.starts, st)
	if len(f.refuse) > 0 {
		err := f.refuse[0]
		f.refuse = f.refuse[1:]
		return nil, err
	}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	w := &fakeWay{Reader: r1, Writer: w2, done: make(chan struct{})}
	w.stop = func() { _ = r1.Close(); _ = w1.Close(); _ = r2.Close(); _ = w2.Close() }
	go func() { _ = proxy.Help(r2, w1, f.dial); w.finish(runner.End{Reason: runner.Exited}, nil) }()
	f.ways = append(f.ways, w)
	return w, nil
}

func (f *carriers) last() *fakeWay {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ways[len(f.ways)-1]
}

func (f *carriers) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.starts) }

func (f *carriers) went() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.dialled) }

// carrying is a guarded world whose traffic proxy is on.
func carrying(t *testing.T, scopeText ...string) (*world, *proxy.Proxy) {
	t.Helper()
	w := guarded(t, scopeText...)
	w.run.names = map[string]string{"app.acme.test": "203.0.113.5"}
	p, err := w.openProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return w, p
}

// goTo asks the proxy for a connection, and returns its answer. 0 is yes.
func goTo(t *testing.T, p *proxy.Proxy, host string, port uint16) (net.Conn, byte) {
	t.Helper()
	c, err := net.Dial("tcp", p.Address().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	user, word := p.Login()
	b := append([]byte{5, 1, 2, 1, byte(len(user))}, user...)
	b = append(append(b, byte(len(word))), word...)
	b = append(append(b, 5, 1, 0, 3, byte(len(host))), host...)
	_, _ = c.Write(binary.BigEndian.AppendUint16(b, port))
	var got [14]byte
	if _, err := io.ReadFull(c, got[:]); err != nil {
		t.Fatalf("%s: %v, %v", host, got, err)
	}
	return c, got[5]
}

func opens(t *testing.T, p *proxy.Proxy, host string, port uint16) net.Conn {
	t.Helper()
	c, code := goTo(t, p, host, port)
	if code != 0 {
		t.Fatalf("%s port %d: answered %d", host, port, code)
	}
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatalf("%s: %v", host, err)
	}
	return c
}

func isOver(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Error("the connection is still open")
	}
}

func isTimeout(err error) bool {
	var n net.Error
	return errors.As(err, &n) && n.Timeout()
}

func TestTheProxyPassesOnlyWhatIsInScope(t *testing.T) {
	w, p := carrying(t, "10.0.0.0/24", "!10.0.0.10", "app.acme.test", "https://pages.acme.test/shop", "https://10.9.0.1:8443", "!http://10.0.0.20/admin")
	w.run.names["pages.acme.test"] = "203.0.113.7"
	opens(t, p, "10.0.0.5", 80)
	opens(t, p, "10.9.0.1", 8443)
	opens(t, p, "app.acme.test", 443)
	opens(t, p, "APP.acme.test.", 443)
	before := len(w.run.went())
	for host, port := range map[string]uint16{
		"10.0.0.10": 80, "10.0.1.1": 80, "other.test": 80, "new.test": 443, "pages.acme.test": 443, "10.0.0.20": 80,
		"10.9.0.1": 80, "127.0.0.1": 80, "::1": 80, "192.0.2.77": 22, "169.254.169.254": 80, "::ffff:10.0.0.10": 80, "0x0a.0.0.10": 80, "localhost": 80,
	} {
		if _, code := goTo(t, p, host, port); code != 2 && code != 1 {
			t.Errorf("%s port %d: answered %d", host, port, code)
		}
	}
	if got := w.run.went()[before:]; len(got) > 0 {
		t.Errorf("left this computer: %v", got)
	}
}

func TestANameThatLeadsElsewhereIsRefused(t *testing.T) {
	w, p := carrying(t)
	w.run.mu.Lock()
	w.run.names["app.acme.test"] = "10.0.0.10" // here it is right, there it is excluded
	w.run.mu.Unlock()
	if _, code := goTo(t, p, "app.acme.test", 443); code == 0 {
		t.Error("it reached an excluded machine")
	}
	w.run.mu.Lock()
	w.run.names["app.acme.test"] = "203.0.113.200" // nobody confirmed this one
	w.run.mu.Unlock()
	if _, code := goTo(t, p, "app.acme.test", 443); code == 0 {
		t.Error("it reached an address that nobody confirmed")
	}
}

func TestTheProxyNeedsTheGateway(t *testing.T) {
	w := newWorld(t) // tools may run without it here
	if _, err := w.openProxy(ctx); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Errorf("%v", err)
	}
	if st := w.ProxyState(); st.On || st.Up || w.run.count() > 0 {
		t.Errorf("%+v", st)
	}
	w = guarded(t)
	w.run.noGate = "no nftables"
	if _, err := w.openProxy(ctx); err == nil || !strings.Contains(err.Error(), "no nftables") || w.run.count() > 0 {
		t.Errorf("%v", err)
	}
	if err := w.AllowUnprotected(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.openProxy(ctx); err == nil || w.run.count() > 0 {
		t.Errorf("%v", err)
	}
}

func TestTheProxyStartsWithEveryLimit(t *testing.T) {
	w := guarded(t)
	day := w.now.UTC()
	w.scope(t, scope.Terms{Permission: scope.OwnLab, Hours: &scope.Hours{Days: 127, Start: day.Sub(day.Truncate(24*time.Hour)) - time.Hour, End: day.Sub(day.Truncate(24*time.Hour)) + time.Hour, Location: time.UTC}}, "10.0.0.0/24", "!10.0.0.10")
	if _, err := w.openProxy(ctx); err != nil {
		t.Fatal(err)
	}
	st := w.run.begun()[0]
	if len(st.Argv) > 0 || st.Unprotected || st.RawSockets || len(st.Files) > 0 || st.Rate != proxyRate || st.EndsAt.IsZero() || st.TimeLimit <= 0 || st.TimeLimit > proxyTime ||
		st.Allow == nil || !blocks(st.Allow.Scope, "10.0.0.10") {
		t.Errorf("%+v", st)
	}
}

func (f *carriers) begun() []runner.Start {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.starts)
}

func TestASmallerScopeCutsTheProxy(t *testing.T) {
	w, p := carrying(t, "10.0.0.0/24", "10.0.1.0/24", "app.acme.test")
	stays, goes, moved := opens(t, p, "10.0.0.5", 80), opens(t, p, "10.0.1.5", 80), opens(t, p, "app.acme.test", 443)
	w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/24", "app.acme.test", "!203.0.113.5")
	isOver(t, goes)
	isOver(t, moved)
	if _, err := stays.Write([]byte("hi")); err != nil {
		t.Error(err)
	}
	if _, err := io.ReadFull(stays, make([]byte, 2)); err != nil {
		t.Error("the other one was cut too:", err)
	}
	if _, code := goTo(t, p, "10.0.1.5", 80); code == 0 {
		t.Error("it can be opened again")
	}
	w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/24", "10.0.1.0/24")
	opens(t, p, "10.0.1.5", 80) // and a larger one counts at once
}

func TestAnExcludedNameThatMovesIsTold(t *testing.T) {
	w, p := carrying(t, "10.0.0.0/24", "!new.test")
	opens(t, p, "10.0.0.5", 80)
	w.dns.mu.Lock()
	w.dns.names["new.test"] = scope.Lookup{Addrs: addrs("10.0.0.9")}
	w.dns.mu.Unlock()
	w.traffic.mu.Lock()
	for _, at := range w.traffic.known { // a minute later
		at.at = time.Time{}
	}
	w.traffic.mu.Unlock()
	if _, code := goTo(t, p, "10.0.0.9", 80); code == 0 {
		t.Error("it reached the excluded name")
	}
	w.run.locked(func() {
		if n := len(w.run.allowed); n == 0 || !blocks(w.run.allowed[n-1].Scope, "10.0.0.9") {
			t.Errorf("the gateway was not told: %+v", w.run.allowed)
		}
	})
}

func (f *fakeRunner) locked(do func()) { f.mu.Lock(); defer f.mu.Unlock(); do() }

func TestTestingHoursEndTheProxy(t *testing.T) {
	w, p := carrying(t)
	yesterday := w.now.AddDate(0, 0, -1)
	c := opens(t, p, "10.0.0.5", 80)
	w.scope(t, scope.Terms{Permission: scope.OwnLab, Expires: yesterday}, "10.0.0.0/24")
	isOver(t, c)
	if _, code := goTo(t, p, "10.0.0.5", 80); code == 0 {
		t.Error("it can be opened outside the hours")
	}
	w.dropTraffic()
	until(t, "the reason", func() bool { st := w.ProxyState(); return !st.Up && strings.Contains(st.Problem, "test") })
}

func TestTheProxyComesBack(t *testing.T) {
	w, p := carrying(t)
	user, word := p.Login()
	c := opens(t, p, "10.0.0.5", 80)
	w.run.refuse = []error{&runner.Error{Code: "busy"}, &runner.Error{Code: "busy"}}
	w.dropTraffic()
	isOver(t, c)
	until(t, "a retry", func() bool { return !w.ProxyState().Up })
	if _, code := goTo(t, p, "10.0.0.5", 80); code == 0 {
		t.Error("it went on without a helper")
	}
	if again, err := w.openProxy(ctx); err != nil || again != p {
		t.Fatal(err)
	}
	if u, x := p.Login(); u != user || x != word {
		t.Error("the login changed, and Burp does not know")
	}
	opens(t, p, "10.0.0.5", 80)
}

func TestAStopIsNotUndone(t *testing.T) {
	w, p := carrying(t)
	w.run.last().finish(runner.End{Reason: runner.Stopped}, nil)
	until(t, "the end", func() bool { st := w.ProxyState(); return !st.Up && strings.Contains(st.Problem, "stopped") })
	w.mendLater()
	id := w.propose(t, command("nmap 10.0.0.5"), action.Run).ID
	w.ends(t, id, casefile.StateDone)
	time.Sleep(50 * time.Millisecond)
	if n := w.run.count(); n != 1 {
		t.Errorf("it was started %d times", n)
	}
	if _, code := goTo(t, p, "10.0.0.5", 80); code == 0 {
		t.Error("it passes")
	}
	if _, err := w.openProxy(ctx); err != nil {
		t.Fatal(err)
	}
	opens(t, p, "10.0.0.5", 80)
}

func TestTheProxyKeepsItsShare(t *testing.T) {
	w, _ := carrying(t)
	w.run.do = untilCancelled
	p := w.propose(t, builtin(action.ServiceScan, "target", "10.0.0.5"), action.Run)
	until(t, "the scan", func() bool { return len(w.run.started()) == 1 })
	w.locked(func() {
		sum := 0
		for _, j := range w.jobs {
			sum += j.rate
		}
		if sum > allRates-proxyRate {
			t.Errorf("a scan got %d", sum)
		}
	})
	w.closeProxy()
	// The other way round: a scan that takes everything comes first.
	w.locked(func() { w.jobs[p.ID].rate = allRates })
	if _, err := w.openProxy(ctx); err == nil || !strings.Contains(err.Error(), "scan") {
		t.Errorf("%v", err)
	}
	if err := w.Cancel(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateCancelled)
	until(t, "the proxy", func() bool { return w.ProxyState().Up })
}

func (w *world) locked(do func()) { w.Engine.mu.Lock(); defer w.Engine.mu.Unlock(); do() }

func TestWhereTheProxyWentIsLoggedOnce(t *testing.T) {
	w, p := carrying(t)
	for range 5 {
		_ = opens(t, p, "app.acme.test", 443).Close()
		_, _ = goTo(t, p, "10.0.0.10", 80)
	}
	w.run.last().finish(runner.End{Reason: runner.Exited, Blocked: []gateway.Blocked{{Address: netip.MustParseAddr("10.0.0.66"), Protocol: "udp", First: 53, Last: 53}}}, nil)
	until(t, "the end", func() bool { return !w.ProxyState().Up })
	w.closeProxy()
	entries, err := w.c.History(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if strings.Contains(e.Event, "proxy_traffic") {
			b, _ := json.Marshal(e.Details)
			got = append(got, string(b))
		}
	}
	if len(got) != 1 || strings.Count(got[0], "app.acme.test:443") != 1 || strings.Count(got[0], "10.0.0.10 port 80/tcp") != 1 || !strings.Contains(got[0], "10.0.0.66 port 53/udp") {
		t.Errorf("%v", got)
	}
	if list, err := w.c.BlockedTraffic(ctx, 10); err != nil || len(list) != 2 {
		t.Errorf("%v, %v", list, err)
	}
}

func TestTheLogOfTheProxyHasAnEnd(t *testing.T) {
	w := newWorld(t)
	l := newTrafficLog(w.Engine)
	for i := range 3 * mostPlaces {
		l.open(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 80).String())
	}
	if len(l.opened) != mostPlaces+1 || !strings.Contains(l.opened[mostPlaces], "more") {
		t.Errorf("%d", len(l.opened))
	}
	l.save()
}

func TestTheProxyOverSSH(t *testing.T) {
	w := newRemoteWorld(t)
	h := w.h
	p, err := w.openProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := opens(t, p, "10.0.0.5", 80)
	l := h.links[0]
	h.last().finish(runner.End{}, runner.ErrAway)
	l.set(false)
	isOver(t, c)
	if _, code := goTo(t, p, "10.0.0.5", 80); code == 0 {
		t.Error("it went somewhere without the connection")
	}
	if _, err := w.openProxy(ctx); err == nil {
		t.Error("it started without a connection")
	}
	l.set(true)
	until(t, "the proxy", func() bool { return w.ProxyState().Up })
	opens(t, p, "10.0.0.5", 80)
}

func TestSwitchingTheServerOffEndsTheProxy(t *testing.T) {
	w, p := carrying(t)
	serves(t, w, servers.Burp)
	c := opens(t, p, "10.0.0.5", 80)
	if err := w.UseServer(ctx, "s1", false); err != nil {
		t.Fatal(err)
	}
	isOver(t, c)
	if st := w.ProxyState(); st.On || st.Up {
		t.Errorf("%+v", st)
	}
	if _, err := net.DialTimeout("tcp", p.Address().String(), time.Second); err == nil {
		t.Error("it still listens")
	}
}
