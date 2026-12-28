package agent

import (
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/proxy/proxytest"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

// lab is a whole workspace whose tools are fake. It contacts nobody.
type lab struct {
	*engine.Engine
	t       *testing.T
	mu      sync.Mutex
	started []string
	starts  []bool // whether each start of the runner could ask for a password
	prints  func(command string) string
	hold    chan struct{}
	now     time.Time // zero for the real time
	gate    bool
	moves   bool
	breaks  bool // the gateway stops during the first tool
	servers madeUp
	proxytest.Helper
}

func newLab(t *testing.T, scopeText ...string) *lab {
	t.Helper()
	l := makeLab(t, &lab{t: t, now: time.Now()}, scopeText...)
	if err := l.AllowUnprotected(t.Context()); err != nil {
		t.Fatal(err)
	}
	return l
}

// guardedLab has a gateway that works, and a clock the test moves.
func guardedLab(t *testing.T) *lab {
	t.Helper()
	return makeLab(t, &lab{t: t, now: time.Now(), gate: true, moves: true})
}

func makeLab(t *testing.T, l *lab, scopeText ...string) *lab {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "acme")
	c, err := casefile.Create(t.Context(), dir, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	l.open(dir)
	if scopeText == nil {
		scopeText = []string{"10.0.0.0/24", "!10.0.0.10", "app.acme.test"}
	}
	l.setScope(scopeText...)
	return l
}

func (l *lab) open(dir string) {
	l.t.Helper()
	e, err := engine.Open(l.t.Context(), dir, engine.Options{OS: "linux", NoGateway: !l.gate, Now: l.clock, Resolver: l, ToolsHost: func() []netip.Addr { return nil },
		Servers: &l.servers, Launch: l.start})
	if err != nil {
		l.t.Fatal(err)
	}
	l.Engine = e
	l.t.Cleanup(func() { _ = e.Close() })
}

func (l *lab) start(ctx context.Context) (engine.Runner, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts = append(l.starts, askpass.From(ctx) != nil)
	return l, nil
}

func (l *lab) setScope(texts ...string) {
	l.t.Helper()
	r := casefile.Revision{Terms: scope.Terms{Permission: scope.OwnLab}}
	for _, s := range texts {
		e, err := scope.ParseEntry(s)
		if err != nil {
			l.t.Fatal(err)
		}
		if e.Value == "app.acme.test" {
			e.Confirmed = []netip.Addr{netip.MustParseAddr("203.0.113.5")}
		}
		r.Entries = append(r.Entries, e)
	}
	if _, _, err := l.SaveScope(l.t.Context(), r); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) Lookup(_ context.Context, name string) (scope.Lookup, error) {
	if name == "app.acme.test" {
		return scope.Lookup{Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}, nil
	}
	return scope.Lookup{}, os.ErrNotExist
}

func (l *lab) Run(ctx context.Context, _ string, st runner.Start, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	end := runner.End{Reason: runner.Exited}
	if started == nil {
		_, _ = io.WriteString(stdout, "version 1\n")
		return end, nil
	}
	command := strings.Join(st.Argv, " ")
	l.mu.Lock()
	l.started = append(l.started, command)
	prints, hold := l.prints, l.hold
	l.mu.Unlock()
	started(runner.Tool{Name: st.Argv[0], Path: "/usr/bin/" + st.Argv[0], SHA256: strings.Repeat("a", 64)})
	if prints != nil {
		_, _ = io.WriteString(stdout, prints(command))
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return runner.End{Reason: runner.Cancelled, Exit: -1}, nil
		}
	}
	if l.breaks {
		l.mu.Lock()
		l.gate = false
		l.mu.Unlock()
		return runner.End{Reason: runner.NoGateway, Exit: -1}, nil
	}
	return end, nil
}

// clock is the time, which only moves with pass if moves is set.
func (l *lab) clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.moves {
		return time.Now()
	}
	return l.now
}

func (l *lab) pass(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = l.now.Add(d)
}

func (*lab) Fetch(context.Context, string, string, runner.Sums, io.Writer) error { return nil }
func (*lab) Delete(string) error                                                 { return nil }
func (*lab) Gone() <-chan struct{}                                               { return nil }
func (l *lab) Close() error                                                      { return nil }
func (l *lab) Gateway() (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.gate, "there is none in this test"
}
func (*lab) Allow(context.Context, runner.Allow) error { return nil }
func (*lab) Inventory(context.Context) ([]runner.Tool, error) {
	return []runner.Tool{{Name: "nmap", Path: "/usr/bin/nmap", SHA256: strings.Repeat("a", 64)}}, nil
}

func (l *lab) ran() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.started...)
}

// evidence saves some, and returns its ID.
func (l *lab) evidence(text string, facts *casefile.Facts) string {
	l.t.Helper()
	e, err := evidence.Save(l.t.Context(), l.Case(), "operator", casefile.NewEvidence{Kind: casefile.Import, Facts: facts}, strings.NewReader(text))
	if err != nil {
		l.t.Fatal(err)
	}
	return e.ID()
}

func seen(host string, port int, product string) casefile.ServiceSeen {
	return casefile.ServiceSeen{Host: host, Port: port, Protocol: "tcp", State: casefile.PortOpen, Product: product}
}

func (l *lab) timeNow() time.Time { return l.now }
