package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
)

// guarded is a world on a Linux tools host, where nobody allowed running
// without the gateway.
func guarded(t *testing.T, scopeText ...string) *world {
	t.Helper()
	w := newWorld(t, scopeText...)
	w.opts.NoGateway = false
	w.setGateway("")
	if err := w.c.SetSetting(ctx, "operator", unprotectedSetting, ""); err != nil {
		t.Fatal(err)
	}
	return w
}

func revision(t *testing.T, texts ...string) casefile.Revision {
	t.Helper()
	return casefile.Revision{Terms: scope.Terms{Permission: scope.OwnLab}, Entries: entries(t, texts...)}
}

func blocks(g scope.Gateway, a string) bool {
	addr := netip.MustParseAddr(a)
	return slices.ContainsFunc(g.Block, func(r scope.Range) bool { return r.Contains(addr) })
}

func TestGatewayGetsTheScopeWithEveryStart(t *testing.T) {
	w := guarded(t, "10.0.0.0/24", "!10.0.0.10", "!app.acme.test")
	p, err := w.Propose(ctx, command("curl -L http://10.0.0.5/"))
	if err != nil || p.Answer != action.Run {
		t.Fatalf("a redirect cannot leave the scope with the gateway on: %+v, %v", p, err)
	}
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v", a, err)
	}
	st := w.run.starts["a-1"]
	if st.Unprotected || st.Allow == nil || st.Allow.Number < 1 {
		t.Fatalf("%+v", st)
	}
	if g := st.Allow.Scope; len(g.Allow) != 1 || !blocks(g, "10.0.0.10") || !blocks(g, "203.0.113.5") || !blocks(g, "10.0.0.255") {
		t.Errorf("%+v", g)
	}
}

func TestNothingRunsWhenTheGatewayDoesNotStart(t *testing.T) {
	w := guarded(t, "10.0.0.0/24")
	w.run.noGate = "no nftables"
	p, err := w.Propose(ctx, command("nmap 10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.Wait(ctx, p.ID)
	if err != nil || a.State != casefile.StateRefused || !strings.Contains(a.Reason, "no nftables") || len(w.run.started()) != 0 {
		t.Fatalf("%+v, %v, %v", a, err, w.run.started())
	}
	// From now on it needs the operator's agreement, like anywhere without one.
	if p, err := w.Preview(ctx, command("nmap 10.0.0.5")); err != nil || p.Answer != action.Refuse || !strings.Contains(p.Reason, "no nftables") {
		t.Errorf("%+v, %v", p, err)
	}
	if err := w.AllowUnprotected(ctx); err != nil {
		t.Fatal(err)
	}
	p, err = w.Propose(ctx, command("nmap 10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Errorf("%+v, %v", a, err)
	}
	if st := w.run.starts["a-2"]; !st.Unprotected || st.Allow != nil {
		t.Errorf("%+v", st)
	}
	// A redirect is unclear again.
	if p, err := w.Preview(ctx, command("curl -L http://10.0.0.5/")); err != nil || p.Answer == action.Run {
		t.Errorf("%+v, %v", p, err)
	}
}

func TestSmallerScopeReachesTheGatewayFirst(t *testing.T) {
	w := guarded(t, "10.0.0.0/24", "10.0.1.0/24")
	w.run.do = untilCancelled
	stays, err1 := w.Propose(ctx, command("nmap 10.0.0.5"))
	stops, err2 := w.Propose(ctx, command("nmap 10.0.1.5"))
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	for len(w.run.started()) < 2 {
		time.Sleep(time.Millisecond)
	}
	_, stopped, err := w.SaveScope(ctx, revision(t, "10.0.0.0/24", "!new.test"))
	if err != nil || !slices.Equal(stopped, []int64{stops.ID}) {
		t.Fatalf("%v, %v", stopped, err)
	}
	if len(w.run.allowed) != 1 {
		t.Fatalf("%+v", w.run.allowed)
	}
	got := w.run.allowed[0]
	for id, st := range w.run.starts {
		if st.Allow != nil && st.Allow.Number >= got.Number {
			t.Errorf("%s has a list as new as the change", id)
		}
	}
	if len(got.Scope.Allow) != 1 || !blocks(got.Scope, "203.0.113.9") {
		t.Errorf("the address of a name that was just excluded is not blocked: %+v", got.Scope)
	}
	// If the gateway does not take it, nothing may carry on under the old rules.
	w.run.allowErr = errors.New("kernel said no")
	_, stopped, err = w.SaveScope(ctx, revision(t, "10.0.0.0/24", "!10.0.0.200"))
	if err == nil || !slices.Equal(stopped, []int64{stays.ID}) {
		t.Errorf("%v, %v", stopped, err)
	}
}

func TestLosingTheGatewayStopsTheAction(t *testing.T) {
	w := guarded(t, "10.0.0.0/24")
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, "partial")
		return ended(runner.NoGateway, -1)
	}
	p, err := w.Propose(ctx, command("nmap 10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.Wait(ctx, p.ID)
	if err != nil || a.State != casefile.StateFailed || !strings.Contains(a.Reason, "gateway stopped working") {
		t.Errorf("%+v, %v", a, err)
	}
	if !w.run.closed {
		t.Error("the runner without a gateway is still in use")
	}
}

func TestLoopbackIsNotTheToolsHost(t *testing.T) {
	w := guarded(t, "127.0.0.1", "::1", "10.0.0.0/24")
	for _, c := range []string{"nmap 127.0.0.1", "curl 'http://[::1]/'"} {
		if p, err := w.Preview(ctx, command(c)); err != nil || p.Answer != action.Refuse || !strings.Contains(p.Reason, "private network") {
			t.Errorf("%s: %+v, %v", c, p, err)
		}
	}
}

// A tool may look up a name in scope and find an address nobody has confirmed.
func TestAddressesOfNamesWaitForAPerson(t *testing.T) {
	w := guarded(t, "app.acme.test", "!10.0.0.10")
	w.run.do = func(context.Context, string, io.Writer) (runner.End, error) {
		return runner.End{Reason: runner.Exited, Found: []gateway.Found{{Name: "app.acme.test", Address: netip.MustParseAddr("10.0.0.77")}}}, nil
	}
	p, err := w.Propose(ctx, command("curl http://app.acme.test/"))
	if err != nil || p.Answer != action.Run {
		t.Fatalf("%+v, %v", p, err)
	}
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v", a, err)
	}
	all, err := w.c.Pending(ctx)
	if err != nil || len(all) != 1 || all[0].Name != "app.acme.test" || all[0].Address != "10.0.0.77" {
		t.Errorf("%+v, %v", all, err)
	}
	if g := w.run.starts["a-1"].Allow.Scope; slices.ContainsFunc(g.Allow, func(x scope.Way) bool { return x.Contains(netip.MustParseAddr("10.0.0.77")) }) {
		t.Error("the new address may be reached before anyone confirmed it")
	}
}

func TestTypedCommandsAreSlowedToo(t *testing.T) {
	w := guarded(t, "10.0.0.0/24", "app.acme.test")
	for command, want := range map[string]struct {
		rate int
		raw  bool
	}{
		"nmap -sS 10.0.0.5":            {50, true},
		"nmap 10.0.0.0/24":             {300, true},
		"nmap 10.0.0.5 10.0.0.6":       {100, true},
		"curl http://app.acme.test/":   {50, false},
		"curl http://10.0.0.5/ # nmap": {50, false},
	} {
		c, err := w.check(ctx, Ask{Actor: action.Operator, Kind: action.Command, Command: command})
		if err != nil || c.Answer == action.Refuse {
			t.Errorf("%s: %+v, %v", command, c.Proposal, err)
			continue
		}
		st, err := w.startFor(c, nil)
		if err != nil || st.Rate != want.rate || st.RawSockets != want.raw {
			t.Errorf("%s: rate %d, raw %v, %v", command, st.Rate, st.RawSockets, err)
		}
	}
}

// To nmap a blocked port looks filtered. Rogue knows better.
func TestBlockedPortsAreNotTested(t *testing.T) {
	const scan = `<?xml version="1.0"?><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>
<port protocol="tcp" portid="80"><state state="filtered"/></port>
<port protocol="tcp" portid="443"><state state="filtered"/></port></ports></host><runstats><finished time="1"/></runstats></nmaprun>`
	for more, want := range map[bool]string{false: "22 open, 80 filtered, 443 not_tested", true: "22 open, 80 not_tested, 443 not_tested"} {
		w := guarded(t, "10.0.0.0/24")
		w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
			_, _ = io.WriteString(out, scan)
			return runner.End{Reason: runner.Exited, MoreBlocked: more, Blocked: []gateway.Blocked{
				{Address: netip.MustParseAddr("10.0.0.5"), Protocol: "tcp", First: 440, Last: 450},
				{Address: netip.MustParseAddr("10.0.0.5"), Protocol: "tcp", First: 22, Last: 22}, // but a later try was answered
				{Address: netip.MustParseAddr("10.0.0.5"), Protocol: "udp", First: 80, Last: 80},
				{Address: netip.MustParseAddr("10.0.0.10"), Protocol: "icmp"}}}, nil
		}
		p, err := w.Propose(ctx, builtin(action.ServiceScan, "target", "10.0.0.5"))
		if err != nil || p.Answer != action.Run {
			t.Fatalf("%+v, %v", p, err)
		}
		if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
			t.Fatalf("%+v, %v", a, err)
		}
		ports, err := w.c.Ports(ctx)
		var got []string
		for _, p := range ports {
			got = append(got, fmt.Sprint(p.Port, " ", p.State))
		}
		if err != nil || strings.Join(got, ", ") != want {
			t.Errorf("more %v: %q, %v", more, got, err)
		}
		all, err := w.c.BlockedBy(ctx)
		if err != nil || fmt.Sprint(all[p.ID]) != "[10.0.0.5 ports 440-450/tcp 10.0.0.5 port 22/tcp 10.0.0.5 port 80/udp 10.0.0.10 (icmp)]" {
			t.Errorf("%v, %v", all, err)
		}
	}
}
