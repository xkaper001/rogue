package engine

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/servers"
)

// fakeServers is a list with one server, which writes down each call it gets.
type fakeServers struct {
	mu     sync.Mutex
	server servers.Server
	tools  []mcp.Tool
	calls  []string
	dials  int
	do     func(ctx context.Context, tool string) (mcp.Result, error)
	gone   chan struct{}
}

func (f *fakeServers) List() ([]servers.Server, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.server
	s.Tools = slices.Clone(s.Tools)
	return []servers.Server{s}, nil
}

func (f *fakeServers) Learn(_ string, now []mcp.Tool) (servers.Server, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.server.Learn(now)
	return f.server, nil
}

func (f *fakeServers) Dial(context.Context, servers.Server) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials++
	f.gone = make(chan struct{})
	return fakeSession{f}, nil
}

type fakeSession struct{ *fakeServers }

func (f fakeSession) Tools(context.Context) ([]mcp.Tool, []mcp.Odd, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tools), nil, nil
}

func (f fakeSession) Call(ctx context.Context, tool string, input json.RawMessage) (mcp.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, tool+" "+string(input))
	do := f.do
	f.mu.Unlock()
	if do != nil {
		return do(ctx, tool)
	}
	return mcp.Result{Text: "said by " + tool}, nil
}
func (f fakeSession) Gone() <-chan struct{} { return f.gone }
func (f fakeSession) Close()                {}

func (f *fakeServers) got() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeServers) change(do func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	do()
}

// serves gives the world a server with the tools read (passive) and send.
func serves(t *testing.T, w *world, preset servers.Preset) *fakeServers {
	t.Helper()
	f := &fakeServers{server: servers.Server{ID: "s1", Name: "Helper", Preset: preset}}
	if preset == servers.Burp {
		f.server.Name = "Burp Suite"
	}
	for _, name := range []string{"read", "send", "off", "get_proxy_http_history", "send_http1_request", "set_user_options"} {
		f.tools = append(f.tools, mcp.Tool{Name: name, Hash: "h-" + name})
	}
	f.server.Learn(f.tools)
	_ = f.server.SetLabel("read", action.Passive, true)
	for _, name := range []string{"read", "send"} {
		if err := f.server.Allow(name, true); err != nil {
			t.Fatal(err)
		}
	}
	w.opts.Servers = f
	if err := w.UseServer(ctx, "s1", true); err != nil {
		t.Fatal(err)
	}
	return f
}

func toServer(mode action.Mode, tool string, input map[string]any) Ask {
	return Ask{Actor: action.Agent, Mode: mode, Kind: action.Call, Call: &Call{Server: "s1", Tool: tool, Input: input}}
}

func TestACallTakesTheWholePath(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	f.do = func(context.Context, string) (mcp.Result, error) {
		return mcp.Result{Text: "hello", Files: []mcp.File{{Type: "image/png", Data: []byte("PNG")}, {Data: []byte("x")}}}, nil
	}
	p := w.propose(t, toServer(action.Assist, "send", map[string]any{"b": "<1>", "a": 2}), action.Ask)
	if p.Always || p.Call == nil || p.Call.Covered || p.Call.Input != `{"a":2,"b":"<1>"}` || !strings.Contains(strings.Join(p.Warnings, " "), "outside Rogue's firewall") {
		t.Errorf("%+v %+v", p, p.Call)
	}
	if len(f.got()) != 0 {
		t.Fatal("it was called before the answer")
	}
	if err := w.Approve(ctx, p.ID, strings.Join(p.Names, " "), true); err != nil {
		t.Fatal(err)
	}
	a := w.ends(t, p.ID, casefile.StateDone)
	if a.Kind != string(action.Call) || a.Command != `Helper: send {"a":2,"b":"<1>"}` || a.ToolsHost != casefile.ThisComputer {
		t.Errorf("%+v", a)
	}
	if got := f.got(); len(got) != 1 || got[0] != `send {"a":2,"b":"<1>"}` {
		t.Errorf("got %v", got)
	}
	for i, want := range []string{"", "image/png", "unknown"} {
		if ev, text := w.evidence(t, int64(i+1)); ev.Type != want || ev.Action != p.ID || i == 0 && text != "hello" {
			t.Errorf("%+v %q", ev, text)
		}
	}
	if c, err := w.Content(ctx, 2); err != nil || strings.Contains(c.Text, "PNG") {
		t.Errorf("%+v %v", c, err)
	}
	if len(w.run.started()) != 0 {
		t.Error("the runner was asked")
	}
}

// No answer but a yes lets a call reach the server.
func TestNoOtherCallReachesTheServer(t *testing.T) {
	w := guarded(t)
	f := serves(t, w, servers.Other)
	job := w.works(t, brief())
	text := func(s string) map[string]any { return map[string]any{"to": s} }

	for _, bad := range []string{
		"10.0.0.10", "http://10.0.0.10:80/x", "0x0a00000a", "http%3A%2F%2F10%2E0%2E0%2E10", "see 10.0.0.10, please",
	} {
		w.propose(t, toServer(action.Assist, "send", text(bad)), action.Refuse)
	}
	p := w.propose(t, toServer(action.Assist, "send", map[string]any{"x": []any{map[string]any{"10.0.0.10": 1}}}), action.Refuse)
	w.ends(t, p.ID, casefile.StateRefused)
	w.propose(t, toServer(action.Direct, "send", text("10.0.0.5")), action.Suggest)
	w.propose(t, toServer(action.Learn, "send", text("10.0.0.5")), action.Suggest)
	p = w.propose(t, alone(toServer(action.Assist, "send", text("10.0.0.5")), job), action.Skip)
	if a := w.ends(t, p.ID, casefile.StateSkipped); !strings.Contains(a.Reason, "outside the network gateway") {
		t.Error(a.Reason)
	}

	p = w.propose(t, toServer(action.Assist, "send", text("10.0.0.5")), action.Ask)
	if err := w.Decline(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.propose(t, toServer(action.Assist, "send", text("10.0.0.5")), action.Refuse)

	for name, a := range map[string]Ask{
		"off":              toServer(action.Assist, "off", nil),
		"unknown":          toServer(action.Assist, "nothing", nil),
		"unknown server":   {Actor: action.Agent, Mode: action.Assist, Kind: action.Call, Call: &Call{Server: "s2", Tool: "send"}},
		"no call":          {Actor: action.Agent, Mode: action.Assist, Kind: action.Call},
		"a credential":     toServer(action.Assist, "read", text("{{cred:x}}")),
		"too much to read": toServer(action.Assist, "read", text(strings.Repeat("a", mostInput))),
	} {
		if p, err := w.Propose(ctx, a); err == nil {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if got := f.got(); len(got) != 0 {
		t.Errorf("the server got %v", got)
	}
}

func TestAChangedToolIsOff(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	p := w.propose(t, toServer(action.Assist, "send", nil), action.Ask)
	f.change(func() { f.tools[1].Hash = "other" })
	if err := w.Approve(ctx, p.ID, strings.Join(p.Names, " "), true); err != nil {
		t.Fatal(err)
	}
	if a := w.ends(t, p.ID, casefile.StateFailed); !strings.Contains(a.Reason, "changed since") {
		t.Error(a.Reason)
	}
	if _, err := w.Propose(ctx, toServer(action.Assist, "send", nil)); err == nil {
		t.Error("the changed tool is still on")
	}
	if len(f.got()) != 0 {
		t.Errorf("got %v", f.got())
	}
	list, err := w.ServerTools(ctx)
	if err != nil || len(list) != 1 || len(list[0].Allowed) != 1 || list[0].Allowed[0].Name != "read" {
		t.Errorf("%+v %v", list, err)
	}
}

func TestAServerIsOffUntilTheWorkspaceUsesIt(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	started := make(chan struct{})
	f.do = func(ctx context.Context, _ string) (mcp.Result, error) {
		close(started)
		<-ctx.Done()
		return mcp.Result{}, ctx.Err()
	}
	running := w.propose(t, toServer(action.Assist, "read", nil), action.Run)
	waiting := w.propose(t, toServer(action.Assist, "send", nil), action.Ask)
	<-started
	if err := w.UseServer(ctx, "s1", false); err != nil {
		t.Fatal(err)
	}
	w.ends(t, running.ID, casefile.StateCancelled)
	w.ends(t, waiting.ID, casefile.StateCancelled)
	dials := f.dials
	if _, err := w.Propose(ctx, toServer(action.Assist, "read", nil)); err == nil || !strings.Contains(err.Error(), "off in this workspace") {
		t.Error(err)
	}
	if list, err := w.ServerTools(ctx); err != nil || len(list) != 0 || f.dials != dials {
		t.Errorf("%v %v, %d connections", list, err, f.dials-dials)
	}
	if err := w.UseServer(ctx, "s2", true); err == nil {
		t.Error("a server that does not exist was switched on")
	}
}

// Without a finished proxy, nothing may send through Burp.
func TestBurpOnlyReads(t *testing.T) {
	w := guarded(t)
	f := serves(t, w, servers.Burp)
	f.change(func() { _ = f.server.Allow("send_http1_request", true) })
	w.ends(t, w.propose(t, toServer(action.Assist, "get_proxy_http_history", nil), action.Run).ID, casefile.StateDone)
	send := func(page string) map[string]any {
		return map[string]any{"content": "GET " + page + " HTTP/1.1\r\nHost: app.acme.test\r\n\r\n", "targetHostname": "app.acme.test", "targetPort": 80, "usesHttps": false}
	}
	w.propose(t, toServer(action.Assist, "send_http1_request", send("/")), action.Refuse)
	w.propose(t, toServer(action.Assist, "send_http1_request", send(`/ HTTP/1.1\r\nHost: 10.0.0.10\r\nX: `)), action.Refuse)
	if _, err := w.Propose(ctx, toServer(action.Assist, "set_user_options", map[string]any{"json": "{}"})); err == nil {
		t.Error("the agent changed Burp's settings")
	}
	if got := f.got(); len(got) != 1 {
		t.Errorf("got %v", got)
	}
}

func TestHowACallEnds(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	for name, x := range map[string]struct {
		r    mcp.Result
		err  error
		want casefile.State
		text string
	}{
		"failed":  {mcp.Result{Failed: true, Text: "no"}, nil, casefile.StateFailed, "no"},
		"refused": {mcp.Result{}, mcp.Refusal{Text: "go away"}, casefile.StateFailed, "go away"},
		"broken":  {mcp.Result{}, errors.New("odd words"), casefile.StateInterrupted, ""},
	} {
		f.change(func() { f.do = func(context.Context, string) (mcp.Result, error) { return x.r, x.err } })
		p := w.propose(t, toServer(action.Assist, "read", nil), action.Run)
		a := w.ends(t, p.ID, x.want)
		if strings.Contains(a.Reason, "odd words") || strings.Contains(a.Reason, "go away") {
			t.Errorf("%s: the words of the server are in the reason: %s", name, a.Reason)
		}
		if got := w.text(p.ID); got != x.text {
			t.Errorf("%s: %q", name, got)
		}
	}
	f.change(func() {
		f.do = func(ctx context.Context, _ string) (mcp.Result, error) { <-ctx.Done(); return mcp.Result{}, ctx.Err() }
	})
	slow := toServer(action.Assist, "read", nil)
	slow.TimeLimit = 20 * time.Millisecond
	w.ends(t, w.propose(t, slow, action.Run).ID, casefile.StateFailed)
}

func TestSecretsInACallAreNotSaved(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	word := strings.Join([]string{"hunter", "2222"}, "")
	header := "Authorization: " + "Bearer " + strings.Repeat("abc123", 5)
	p := w.propose(t, toServer(action.Assist, "read", map[string]any{"line": header, "form": "pass" + "word=" + word}), action.Run)
	a := w.ends(t, p.ID, casefile.StateDone)
	if strings.Contains(a.Command, word) || strings.Contains(a.Command, "abc123") {
		t.Errorf("saved %s", a.Command)
	}
	if got := f.got(); !strings.Contains(got[0], word) {
		t.Errorf("the server got %v", got)
	}
}

func TestAChangedScopeEndsCalls(t *testing.T) {
	w := newWorld(t)
	f := serves(t, w, servers.Other)
	started := make(chan string, 2)
	f.do = func(ctx context.Context, tool string) (mcp.Result, error) {
		started <- tool
		<-ctx.Done()
		return mcp.Result{}, ctx.Err()
	}
	send := w.propose(t, toServer(action.Assist, "send", nil), action.Ask)
	if err := w.Approve(ctx, send.ID, strings.Join(send.Names, " "), true); err != nil {
		t.Fatal(err)
	}
	read := w.propose(t, toServer(action.Assist, "read", nil), action.Run)
	<-started
	<-started
	if stopped := w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/25"); !slices.Equal(stopped, []int64{send.ID}) {
		t.Errorf("stopped %v", stopped)
	}
	w.ends(t, send.ID, casefile.StateCancelled)
	if a, err := w.c.Action(ctx, read.ID); err != nil || a.State != casefile.StateRunning {
		t.Errorf("%+v %v", a, err)
	}
}
