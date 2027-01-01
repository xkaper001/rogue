package app_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// helper adds a server with the tools read and send, both allowed.
func helper(t *testing.T, w *apptest.World) app.Server {
	t.Helper()
	w.Server.Has("read", "send")
	d := app.NewServerDraft()
	if err := errors.Join(w.App.SetServerKind(&d.Server, app.OtherServer), w.App.SetServerPlace(&d.Server, "127.0.0.1:7000/mcp"), w.App.SetServerName(&d.Server, "Helper")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.App.CheckServer(ctx, &d.Server); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.App.AddServer(d.Server), w.App.LabelTool(d.ID, "read", "passive", true), w.App.AllowTool(d.ID, "read", true), w.App.AllowTool(d.ID, "send", true)); err != nil {
		t.Fatal(err)
	}
	return d.Server
}

func TestAddingAServer(t *testing.T) {
	w := apptest.New(t)
	w.Server.Has("get_proxy_http_history", "send_http1_request", "send_to_intruder", "set_user_options", "brand_new")
	d := app.NewServerDraft()
	if err := errors.Join(w.App.SetServerKind(&d.Server, app.Burp), w.App.SetToken(&d.Server, "a-token"), w.App.SaveServerDraft(d)); err != nil {
		t.Fatal(err)
	}
	again, err := w.App.LoadServerDraft()
	if err != nil || again.Address != "http://127.0.0.1:9876/mcp" || again.ID != d.ID {
		t.Fatalf("%+v %v", again, err)
	}
	if err := w.App.AddServer(again.Server); err == nil {
		t.Error("a server was added that nobody checked")
	}
	if _, err := w.App.CheckServer(ctx, &again.Server); err != nil {
		t.Fatal(err)
	}
	on := []string{}
	for _, x := range again.Tools {
		if x.Allowed {
			on = append(on, x.Name)
		}
	}
	if !slices.Equal(on, []string{"get_proxy_http_history", "send_http1_request"}) || !slices.Equal(w.Server.Tokens(), []string{"a-token"}) {
		t.Errorf("on %v, tokens %v", on, w.Server.Tokens())
	}
	if err := w.App.AddServer(again.Server); err != nil {
		t.Fatal(err)
	}
	if err := w.App.AddServer(again.Server); err == nil {
		t.Error("the same server was added twice")
	}
	if d, err := w.App.LoadServerDraft(); err != nil || d.Preset != "" {
		t.Errorf("the draft is still there: %+v %v", d, err)
	}
	file := filepath.Join(os.Getenv("ROGUE_HOME"), "servers.json")
	b, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(b), "a-token") {
		t.Errorf("%s %v", b, err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}

	id := again.ID
	if err := w.App.AllowTool(id, "set_user_options", true); err == nil {
		t.Error("a settings tool was allowed")
	}
	if err := w.App.LabelTool(id, "send_http1_request", "passive", true); err == nil {
		t.Error("sending became passive")
	}
	if err := w.App.LabelTool(id, "send_to_intruder", "active", false); !errors.Is(err, app.ErrLower) {
		t.Error(err)
	}
	if err := w.App.RemoveServer(id); err != nil {
		t.Fatal(err)
	}
	if err := w.App.AllowTool(id, "brand_new", true); err == nil {
		t.Error("a tool of a server that is gone was allowed")
	}
}

func TestThePlaceOfAServer(t *testing.T) {
	w := apptest.New(t)
	d := app.NewServerDraft()
	if err := w.App.SetServerKind(&d.Server, app.OtherServer); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable() // a program that is there
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"127.0.0.1:9000":                  "http://127.0.0.1:9000",
		"https://tools.acme.test/mcp":     "https://tools.acme.test/mcp",
		self + " --at http://127.0.0.1:1": self + " --at http://127.0.0.1:1",
		self + ` "two words" x`:           self + " 'two words' x",
	} {
		if err := w.App.SetServerPlace(&d.Server, text); err != nil || app.ServerPlace(d.Server) != want {
			t.Errorf("%s: %q %v", text, app.ServerPlace(d.Server), err)
		}
	}
	for _, text := range []string{"", "http://192.0.2.1/", `helper "open`, "ftp://127.0.0.1/", "http://a:b@127.0.0.1/"} {
		if err := w.App.SetServerPlace(&d.Server, text); err == nil {
			t.Errorf("%q was taken", text)
		}
	}
	if err := w.App.SetServerKind(&d.Server, app.Burp); err != nil {
		t.Fatal(err)
	}
	if err := w.App.SetServerPlace(&d.Server, "127.0.0.1:9999"); err != nil || d.Address != "http://127.0.0.1:9999/mcp" {
		t.Error(d.Address, err)
	}
	if err := w.App.SetServerPlace(&d.Server, "10.0.0.5:9876"); err == nil {
		t.Error("Burp on another computer was taken")
	}
}

// A token goes only to the server it was typed for.
func TestATokenStaysWithItsServer(t *testing.T) {
	w := apptest.New(t)
	d := app.NewServerDraft()
	if err := errors.Join(w.App.SetServerKind(&d.Server, app.OtherServer), w.App.SetServerPlace(&d.Server, "127.0.0.1:7000"), w.App.SetToken(&d.Server, "a-token"), w.App.SetServerPlace(&d.Server, "127.0.0.1:7001")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.App.CheckServer(ctx, &d.Server); err != nil {
		t.Fatal(err)
	}
	if got := w.Server.Tokens(); !slices.Equal(got, []string{""}) {
		t.Errorf("sent %q", got)
	}
}

func TestAServerInAWorkspace(t *testing.T) {
	w, ws := lab(t)
	s := helper(t, w)
	before := len(w.Server.Tokens())
	st, err := ws.ServerState(ctx, s.ID)
	if err != nil || st.On || st.Connected {
		t.Errorf("a new workspace: %+v %v", st, err)
	}
	if err := errors.Join(ws.UseServer(ctx, s.ID, true), ws.ConnectServer(ctx, s.ID)); err != nil {
		t.Fatal(err)
	}
	if st, err := ws.ServerState(ctx, s.ID); err != nil || !st.On || !st.Connected || len(w.Server.Tokens()) != before+1 {
		t.Errorf("%+v %v", st, err)
	}
	w.Server.Change("send", "Now something else")
	if err := ws.ConnectServer(ctx, s.ID); err != nil {
		t.Fatal(err)
	}
	list, err := w.App.Servers()
	if err != nil {
		t.Fatal(err)
	}
	if x, _ := list[0].Tool("send"); x.Allowed || !x.Changed {
		t.Errorf("%+v", x)
	}
	if err := ws.UseServer(ctx, s.ID, false); err != nil {
		t.Fatal(err)
	}
	if st, err := ws.ServerState(ctx, s.ID); err != nil || st.On || st.Connected {
		t.Errorf("%+v %v", st, err)
	}
	other := w.Workspace(t, app.Draft{Name: "other", Targets: rules("10.0.0.0/24")})
	defer other.Close()
	if st, err := other.ServerState(ctx, s.ID); err != nil || st.On {
		t.Errorf("%+v %v", st, err)
	}
}

// What the agent suggests in Learn is started by the operator, with
// everything that is hidden in the saved copy.
func TestStartingASuggestedCall(t *testing.T) {
	w, ws := lab(t)
	s := helper(t, w)
	if err := ws.UseServer(ctx, s.ID, true); err != nil {
		t.Fatal(err)
	}
	ai := app.AI{ID: "a", Address: "https://ai.example/v1", Model: "example-large", KeyFrom: "none"}
	ai.Fill()
	if err := w.App.SaveAI(ai); err != nil {
		t.Fatal(err)
	}
	if err := ws.SetMode(ctx, app.Learn); err != nil {
		t.Fatal(err)
	}
	word := "pass" + "word=" + "hunter2222"
	w.AI.Does("use_server_tool", `{"server":"Helper","tool":"send","input":{"to":"10.0.0.5","form":"`+word+`"},"why":"look"}`).Says("done")
	if err := ws.Say(ctx, "", "go on"); err != nil {
		t.Fatal(err)
	}
	idle(t, ws)
	var id int64
	for id == 0 {
		for _, j := range load(t, ws).Jobs {
			if j.State == "proposed" {
				id = j.ID
			}
		}
	}
	if len(w.Server.Calls()) != 0 {
		t.Fatal("a suggestion ran")
	}
	c, err := ws.CheckCall(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Start(ctx, c, strings.Join(c.Names, " "), true); err != nil {
		t.Fatal(err)
	}
	idle(t, ws)
	if got := w.Server.Calls(); len(got) != 1 || !strings.Contains(got[0], word) {
		t.Errorf("called %v", got)
	}
	if _, err := ws.CheckCall(ctx, 999); err == nil {
		t.Error("a call that nobody suggested can be started")
	}
}

func TestWhatTheScreensShowOfAServer(t *testing.T) {
	w := apptest.New(t)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24")})
	s := helper(t, w)
	count := func(open *app.Workspace, want int) {
		t.Helper()
		if n, err := w.App.ServerUsers(ctx, open); err != nil || n[s.ID] != want {
			t.Errorf("on in %d workspaces, %v", n[s.ID], err)
		}
	}
	count(ws, 0)
	if err := errors.Join(ws.UseServer(ctx, s.ID, true), ws.ConnectServer(ctx, s.ID)); err != nil {
		t.Fatal(err)
	}
	count(ws, 1)
	count(nil, 1)
	snap, err := ws.Load(ctx)
	if err != nil || len(snap.Servers) != 1 || !snap.Servers[0].Connected || snap.Servers[0].Covered || snap.Servers[0].Name != "Helper" {
		t.Errorf("%+v, %v", snap.Servers, err)
	}
	if text, err := w.App.ReadTool(ctx, s, "read"); err != nil || !strings.Contains(text, "Made-up tool read") || !strings.Contains(text, `"type": "object"`) {
		t.Errorf("%q, %v", text, err)
	}
	if _, err := w.App.ReadTool(ctx, s, "gone"); err == nil {
		t.Error("read a tool that is not there")
	}
	if err := ws.Close(); err != nil {
		t.Fatal(err)
	}
	count(nil, 1)
}
