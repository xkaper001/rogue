package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/burp/burptest"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/servers"
)

// burps gives a world a made-up Burp that is on, with every tool the agent can get.
func burps(t *testing.T, w *world) (*fakeServers, *burptest.Burp) {
	t.Helper()
	b := burptest.New()
	f := &fakeServers{server: servers.Server{ID: "s1", Name: "Burp Suite", Preset: servers.Burp, Address: "http://127.0.0.1:9876/mcp"}, burp: b, dir: t.TempDir()}
	for _, name := range burptest.Tools {
		f.tools = append(f.tools, mcp.Tool{Name: name, Hash: "h-" + name})
	}
	f.server.Learn(f.tools)
	if err := f.server.Allow("send_to_intruder", true); err != nil {
		t.Fatal(err)
	}
	w.opts.Servers = f
	if err := w.UseServer(ctx, "s1", true); err != nil {
		t.Fatal(err)
	}
	return f, b
}

func burpWorld(t *testing.T, scopeText ...string) (*world, *fakeServers, *burptest.Burp) {
	t.Helper()
	w := guarded(t, scopeText...)
	w.run.Leads("app.acme.test", "203.0.113.5")
	f, b := burps(t, w)
	return w, f, b
}

func request(host, page string) map[string]any {
	return map[string]any{"content": "GET " + page + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n", "targetHostname": host, "targetPort": 80, "usesHttps": false}
}

// yes starts a call of the agent and agrees to it.
func (w *world) yes(t *testing.T, tool string, in map[string]any) Proposal {
	t.Helper()
	p := w.propose(t, toServer(action.PlanMode, tool, in), action.Ask)
	if p.Call == nil || !p.Call.Covered {
		t.Errorf("%+v", p.Call)
	}
	if err := w.Approve(ctx, p.ID, strings.Join(p.Names, " "), true); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestARequestOfTheAgentTakesTheProxy(t *testing.T) {
	w, _, b := burpWorld(t)
	b.Keeps = true
	for range 3 { // the second and third use the connection again
		p := w.yes(t, "send_http1_request", request("app.acme.test", "/"))
		w.ends(t, p.ID, casefile.StateDone)
	}
	if got := w.run.Went(); len(got) != 1 || !strings.HasPrefix(got[0], "app.acme.test:") || len(b.Direct()) > 0 {
		t.Errorf("went %v, directly %v", got, b.Direct())
	}
	if _, text := w.evidence(t, 1); !strings.Contains(text, "200 OK") {
		t.Error(text)
	}
	// A tab sends nothing yet, so nothing is missed.
	w.ends(t, w.yes(t, "create_repeater_tab", request("app.acme.test", "/")).ID, casefile.StateDone)
	if st, err := w.ServerState(ctx, "s1"); err != nil || !st.On || !st.Connected || st.ReadOnly != "" || st.Unread {
		t.Errorf("%+v, %v", st, err)
	}
}

func TestTheOperatorsBrowsingStaysInScope(t *testing.T) {
	w, _, b := burpWorld(t)
	if err := w.ConnectServer(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if got := b.Send(ctx, "10.0.0.5", 80, "hello"); !strings.HasSuffix(got, "hello") {
		t.Errorf("%q", got)
	}
	for _, host := range []string{"10.0.0.10", "elsewhere.test", "127.0.0.1", "169.254.169.254"} {
		if got := b.Send(ctx, host, 80, "hello"); got != "<no response>" {
			t.Errorf("%s: %q", host, got)
		}
	}
	if len(b.Direct()) > 0 || slices.ContainsFunc(w.run.Went(), func(s string) bool { return !strings.HasPrefix(s, "10.0.0.5:") }) {
		t.Errorf("%v, %v", b.Direct(), w.run.Went())
	}
}

func TestARequestThatIsMissedStopsBurp(t *testing.T) {
	w, _, b := burpWorld(t)
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/")).ID, casefile.StateDone)
	b.Set(func(b *burptest.Burp) { b.Denies = true })
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/no")).ID, casefile.StateDone) // no alarm
	b.Set(func(b *burptest.Burp) { b.Denies, b.Leaks = false, true })
	p := w.yes(t, "send_http1_request", request("app.acme.test", "/two"))
	if a := w.ends(t, p.ID, casefile.StateFailed); a.Reason != Missed {
		t.Errorf("%q", a.Reason)
	}
	until(t, "Burp to be off", func() bool { ids, err := w.ServersOn(ctx); return err == nil && len(ids) == 0 })
	until(t, "the proxy to end", func() bool { return !w.ProxyState().On })
	if _, err := w.Propose(ctx, toServer(action.PlanMode, "send_http1_request", request("app.acme.test", "/three"))); err == nil {
		t.Error("it can still be used")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.ContainsFunc(w.events, func(ev Event) bool { return ev.Note == Missed }) {
		t.Error("nobody was told")
	}
}

// Someone sets an upstream proxy again while Burp is in use. It is in scope, so
// the traffic proxy lets it pass, but nobody can tell where it leads.
func TestAnUpstreamProxyThatComesBack(t *testing.T) {
	w, _, b := burpWorld(t)
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/")).ID, casefile.StateDone)
	for _, level := range []string{"user_options", "project_options"} {
		b.Change(level, "upstream_proxy", "servers", []any{map[string]any{"enabled": true, "destination_host": "*", "proxy_host": "10.0.0.7", "proxy_port": 80}})
	}
	if a := w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/two")).ID, casefile.StateFailed); a.Reason != Missed {
		t.Errorf("%q", a.Reason)
	}
	until(t, "Burp to be off", func() bool { ids, err := w.ServersOn(ctx); return err == nil && len(ids) == 0 })

	// Switched on again, Rogue sets everything once more.
	if err := w.UseServer(ctx, "s1", true); err != nil {
		t.Fatal(err)
	}
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/three")).ID, casefile.StateDone)
	if len(b.Direct()) > 0 {
		t.Errorf("%v", b.Direct())
	}
}

func TestBurpClosesInTheMiddle(t *testing.T) {
	w, f, b := burpWorld(t)
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/")).ID, casefile.StateDone)
	f.change(func() {
		f.burp = nil
		f.do = func(context.Context, string) (mcp.Result, error) {
			close(f.gone)
			return mcp.Result{}, errors.New("the connection ended")
		}
	})
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/two")).ID, casefile.StateInterrupted) // it may have been sent
	until(t, "the end to be noticed", func() bool { st, err := w.ServerState(ctx, "s1"); return err == nil && !st.Connected })

	// It is started again with its own settings, as after a new project.
	fresh := burptest.New()
	f.change(func() { f.burp, f.do = fresh, nil })
	p := w.yes(t, "send_http1_request", request("app.acme.test", "/three"))
	w.ends(t, p.ID, casefile.StateDone)
	if fresh.Changes() == 0 || len(fresh.Direct())+len(b.Direct()) > 0 {
		t.Errorf("%d changes, directly %v %v", fresh.Changes(), fresh.Direct(), b.Direct())
	}
}

func TestWithoutTheGatewayBurpOnlyReads(t *testing.T) {
	w := newWorld(t) // tools may run without it, and Burp still may not
	f, b := burps(t, w)
	w.ends(t, w.propose(t, toServer(action.PlanMode, "get_proxy_http_history", nil), action.Run).ID, casefile.StateDone)
	for _, tool := range []string{"send_http1_request", "create_repeater_tab", "send_to_intruder"} {
		p := w.propose(t, toServer(action.PlanMode, tool, request("app.acme.test", "/")), action.Refuse)
		if !strings.Contains(p.Reason, "gateway") || !strings.Contains(p.Reason, "Linux tools host") {
			t.Errorf("%s: %s", tool, p.Reason)
		}
	}
	if b.Changes() > 0 || !slices.Equal(b.Calls(), []string{"get_proxy_http_history"}) {
		t.Errorf("%v", f.got())
	}
	if st, err := w.ServerState(ctx, "s1"); err != nil || !st.Connected || st.ReadOnly == "" {
		t.Errorf("%+v, %v", st, err)
	}
}

func TestABurpThatDoesNotTakeTheProxyIsNotConnected(t *testing.T) {
	for name, change := range map[string]func(*burptest.Burp){
		"editing is off":     func(b *burptest.Burp) { b.Locked = true },
		"a project that won": func(b *burptest.Burp) { b.Eats = true },
		"an unknown setting": func(b *burptest.Burp) { b.Change("user_options", "socks_proxy", "except_for", "x") },
	} {
		w, _, b := burpWorld(t)
		change(b)
		if _, err := w.Propose(ctx, toServer(action.PlanMode, "get_proxy_http_history", nil)); err == nil || !strings.Contains(err.Error(), "not connected") {
			t.Errorf("%s: %v", name, err)
		}
		if st, err := w.ServerState(ctx, "s1"); err != nil || st.Connected || st.Problem == "" {
			t.Errorf("%s: %+v, %v", name, st, err)
		}
		if slices.Contains(b.Calls(), "get_proxy_http_history") {
			t.Errorf("%s: it was used", name)
		}
	}
	w, _, b := burpWorld(t)
	b.Hides = true
	if err := w.ConnectServer(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := w.ServerState(ctx, "s1"); !st.Unread || !st.Connected {
		t.Errorf("%+v", st)
	}
}

func TestOneWorkspaceUsesBurp(t *testing.T) {
	w, f, _ := burpWorld(t)
	if err := w.ConnectServer(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	other := guarded(t)
	g, _ := burps(t, other)
	g.dir = f.dir
	var used *burp.UsedError
	if err := other.ConnectServer(ctx, "s1"); !errors.As(err, &used) || !strings.Contains(used.By, "acme") {
		t.Errorf("%v", err)
	}
	if err := w.UseServer(ctx, "s1", false); err != nil {
		t.Fatal(err)
	}
	if err := other.ConnectServer(ctx, "s1"); err != nil {
		t.Error(err)
	}
}

func TestBurpLeftBehindHasNoConnection(t *testing.T) {
	w, f, b := burpWorld(t)
	if err := w.ConnectServer(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := w.UseServer(ctx, "s1", false); err != nil {
		t.Fatal(err)
	}
	if got := b.Send(ctx, "10.0.0.5", 80, "hello"); got != "<no response>" || len(b.Direct()) > 0 {
		t.Errorf("%q, %v", got, b.Direct())
	}
	if left, err := burp.Changed(f.dir, 9876); err != nil || !left {
		t.Error("nobody will be asked about the old settings", err)
	}
}

func TestAWebsiteWithAnExcludedPageIsNotForBurp(t *testing.T) {
	w, _, _ := burpWorld(t, "10.0.0.0/24", "app.acme.test", "!http://app.acme.test/admin", "http://203.0.113.70/shop")
	for host, page := range map[string]string{"app.acme.test": "/ok", "203.0.113.70": "/shop/1"} {
		p := w.propose(t, toServer(action.PlanMode, "send_http1_request", request(host, page)), action.Refuse)
		if !strings.Contains(p.Reason, "sees no pages") {
			t.Errorf("%s: %s", host, p.Reason)
		}
	}
	w.propose(t, toServer(action.PlanMode, "send_http1_request", request("10.0.0.5", "/")), action.Ask)
}

func TestNothingIsSentWhileTheProxyIsDown(t *testing.T) {
	w, _, b := burpWorld(t)
	w.run.Refusing(errors.New("no helper"), errors.New("no helper"), errors.New("no helper"))
	p := w.yes(t, "send_http1_request", request("app.acme.test", "/"))
	if a := w.ends(t, p.ID, casefile.StateFailed); !strings.Contains(a.Reason, "nothing was sent") {
		t.Errorf("%q", a.Reason)
	}
	if slices.Contains(b.Calls(), "send_http1_request") {
		t.Error("it was sent")
	}
	w.run.Refusing()
	w.ends(t, w.yes(t, "send_http1_request", request("app.acme.test", "/")).ID, casefile.StateDone)
}

func TestAutonomousNeverSendsThroughBurp(t *testing.T) {
	w, _, b := burpWorld(t)
	p, err := w.Propose(ctx, toServer(action.AutoMode, "send_http1_request", request("app.acme.test", "/")))
	if err != nil || p.Answer == action.Run || p.Answer == action.Ask {
		t.Errorf("%+v, %v", p, err)
	}
	if slices.Contains(b.Calls(), "send_http1_request") {
		t.Error("it was sent")
	}
}
