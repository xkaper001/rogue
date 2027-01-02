// Package apptest gives tests an app whose tools and name servers are fake. It
// starts no program and contacts nobody.
package apptest

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/lab/labtest"
	"github.com/xkaper001/rogue/internal/proxy/proxytest"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/skills"
)

// World is everything outside Rogue.
type World struct {
	App *app.App
	AI  *AI

	mu      sync.Mutex
	started []string
	lookups []string
	outputs []output
	names   map[string]string
	hold    chan struct{}
	slow    time.Duration
	left    int
	guarded bool
	blocked []gateway.Blocked
	SSH     []string          // the names in the SSH settings
	Failing error             // what starting the runner answers
	Sudo    Login             // on this computer
	Docker  *labtest.Docker   // the same on every host
	Proxy   *proxytest.Helper // where the traffic proxy leads, on every host
	Server  *Server           // the only MCP server, at every address
}

type output struct{ part, text string }

// New makes an app with its files in a folder of the test.
func New(t *testing.T) *World {
	t.Helper()
	keyring.MockInit()
	t.Setenv("ROGUE_HOME", t.TempDir())
	t.Setenv("ROGUE_WORKSPACES", t.TempDir())
	t.Setenv("TZ", "UTC")
	w := &World{names: map[string]string{}, Docker: labtest.New(), Proxy: &proxytest.Helper{}}
	// The list of skills is on a real website, so tests get an empty one.
	w.App = &app.App{SkillStore: &skills.Store{Dir: t.TempDir()}, SSHNames: func() []string { return w.SSH }, SSHUser: func(context.Context, string) string { return "kali" }, Options: engine.Options{
		OS: "linux", NoGateway: true, Resolver: w, ToolsHost: func() []netip.Addr { return nil },
		Launch: func(ctx context.Context) (engine.Runner, error) {
			if w.Failing != nil {
				return nil, w.Failing
			}
			terminal := &hosts.Terminal{Ask: askpass.From(ctx)}
			if err := w.Sudo.let(ctx, terminal, askpass.Question{Program: "sudo", Why: "Rogue starts each tool as its own user"}, errors.New("the runner did not start: 3 incorrect password attempts")); err != nil {
				return nil, err
			}
			return fake{w, make(chan struct{})}, nil
		},
	}}
	if err := w.App.SetSetup(app.SetupDone); err != nil {
		t.Fatal(err)
	}
	w.App.Docker = w.Docker.Run
	w.Server = &Server{}
	w.App.Dial = w.Server.dial
	w.AI = &AI{Models: []app.AIModel{{Name: "example-large", Window: 200_000}, {Name: "example-small"}}}
	w.AI.use(w)
	return w
}

// LockKeychain makes the keychain refuse everything from now on.
func LockKeychain() { keyring.MockInitWithError(errors.New("the keychain is locked")) }

// Answer makes every command holding part print text.
func (w *World) Answer(part, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.outputs = append(w.outputs, output{part, text})
}

// Guard gives the world a gateway, which stops every tool at these ports.
func (w *World) Guard(address, protocol string, first, last uint16) {
	w.App.Options.NoGateway = false
	w.guarded, w.blocked = true, []gateway.Blocked{{Address: netip.MustParseAddr(address), Protocol: protocol, First: first, Last: last}}
}

// Name gives a name an address.
func (w *World) Name(name, addr string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.names[name] = addr
}

// Hold keeps every tool running from now on, until the returned function is
// called or it is stopped.
func (w *World) Hold() (release func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ch := make(chan struct{})
	w.hold = ch
	return sync.OnceFunc(func() { close(ch) })
}

// Started lists the commands that ran.
func (w *World) Started() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.started...)
}

// Lookups lists the names that were looked up.
func (w *World) Lookups() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.lookups...)
}

// Slow makes every lookup of a name take this long from now on.
func (w *World) Slow(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.slow = d
}

// Left counts the slow lookups that nobody waited for until the end.
func (w *World) Left() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.left
}

// Lookup implements engine.Resolver.
func (w *World) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	w.mu.Lock()
	w.lookups = append(w.lookups, name)
	slow, addr := w.slow, w.names[name]
	w.mu.Unlock()
	if slow > 0 {
		select {
		case <-time.After(slow):
		case <-ctx.Done():
			w.mu.Lock()
			w.left++
			w.mu.Unlock()
			return scope.Lookup{}, ctx.Err()
		}
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return scope.Lookup{Addrs: []netip.Addr{a}}, nil
	}
	return scope.Lookup{}, errors.New("no such name")
}

// Workspace creates a workspace and opens it, ready to run tools.
func (w *World) Workspace(t *testing.T, d app.Draft) *app.Workspace {
	t.Helper()
	ctx := context.Background()
	if d.ID == "" {
		d.ID = app.NewDraft().ID
	}
	if d.Permission == "" {
		d.Permission = "own_lab"
	}
	dir, err := w.App.Create(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := w.App.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.AllowWithoutGateway(ctx); err != nil {
		t.Fatal(err)
	}
	return ws
}

type fake struct {
	w    *World
	gone chan struct{}
}

func (f fake) Run(ctx context.Context, _ string, st runner.Start, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	end := runner.End{Reason: runner.Exited, Blocked: f.w.blocked}
	if started == nil {
		_, _ = io.WriteString(stdout, "version 1\n")
		return end, nil
	}
	text, _ := f.w.answer(st)
	f.w.mu.Lock()
	hold := f.w.hold
	f.w.mu.Unlock()
	started(runner.Tool{Name: st.Argv[0], Path: "/usr/bin/" + st.Argv[0], SHA256: strings.Repeat("a", 64)})
	_, _ = io.WriteString(stdout, text)
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return runner.End{Reason: runner.Cancelled, Exit: -1}, nil
		}
	}
	return end, nil
}
func (fake) Fetch(context.Context, string, string, runner.Sums, io.Writer) error { return nil }
func (fake) Delete(string) error                                                 { return nil }
func (fake) Inventory(context.Context) ([]runner.Tool, error) {
	var out []runner.Tool
	for _, n := range []string{"nmap", "dig", "curl", "ffuf", "whatweb"} {
		out = append(out, runner.Tool{Name: n, Path: "/usr/bin/" + n, SHA256: strings.Repeat("a", 64)})
	}
	return out, nil
}
func (f fake) Gone() <-chan struct{}   { return f.gone }
func (fake) Close() error              { return nil }
func (f fake) Gateway() (bool, string) { return f.w.guarded, "there is none in this test" }
func (f fake) Proxy(ctx context.Context, id string, st runner.Start) (runner.Way, error) {
	return f.w.Proxy.Proxy(ctx, id, st)
}
func (fake) Allow(context.Context, runner.Allow) error { return nil }

// answer notes that a tool ran, and says what it prints and whether it goes on.
func (w *World) answer(st runner.Start) (text string, hold bool) {
	command := strings.Join(st.Argv, " ")
	w.mu.Lock()
	defer w.mu.Unlock()
	w.started = append(w.started, command)
	for _, o := range w.outputs {
		if strings.Contains(command, o.part) {
			text = o.text
		}
	}
	return text, w.hold != nil
}

// NmapXML is made-up output of a scan of one host with these open ports.
func NmapXML(host string, ports ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="` + host + `" addrtype="ipv4"/><ports>`)
	for _, p := range ports {
		f := strings.SplitN(p, " ", 3)
		b.WriteString(`<port protocol="tcp" portid="` + f[0] + `"><state state="open"/><service name="` + f[1] + `" product="` + f[2] + `"/></port>`)
	}
	b.WriteString(`</ports></host><runstats><finished time="2"/></runstats></nmaprun>`)
	return b.String()
}
