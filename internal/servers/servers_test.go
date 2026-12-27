package servers

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/mcp"
)

func TestMain(m *testing.M) {
	keyring.MockInit()
	os.Exit(m.Run())
}

func burp() Server {
	return Server{ID: "b", Name: "Burp Suite", Preset: Burp, Address: "http://127.0.0.1:9876/mcp"}
}

func tools(names ...string) (out []mcp.Tool) {
	for _, n := range names {
		out = append(out, mcp.Tool{Name: n, Hash: "1"})
	}
	return out
}

func TestOnlyKnownToolsStartOn(t *testing.T) {
	s := burp()
	list := tools("something_new", "send_to_intruder", "set_user_options", "send_http1_request", "get_proxy_http_history", "generate_collaborator_payload")
	if !s.Learn(list) || s.Learn(list) {
		t.Error("it does not know what changed")
	}
	want := map[string]bool{"get_proxy_http_history": true, "send_http1_request": true}
	for _, x := range list {
		if on := s.May(x) == nil; on != want[x.Name] {
			t.Errorf("%s is on: %v", x.Name, on)
		}
	}
	if s.Tools[0].Name != "get_proxy_http_history" || s.Tools[5].Name != "something_new" {
		t.Errorf("%+v", s.Tools)
	}
	// One that a preset knows, but that only appears later, is new.
	s.Learn(append(list, tools("url_encode")...))
	if s.May(tools("url_encode")[0]) == nil {
		t.Error("a tool that appeared later is on")
	}
	o := Server{Name: "x", Preset: Other}
	o.Learn(tools("get_proxy_http_history"))
	if o.May(tools("get_proxy_http_history")[0]) == nil || o.Tools[0].Risk() != action.Active {
		t.Error("another server uses the labels of Burp")
	}
}

func TestAChangedToolIsOff(t *testing.T) {
	s := burp()
	s.Learn(tools("send_http1_request"))
	now := tools("send_http1_request")
	now[0].Hash = "2"
	if s.May(now[0]) == nil {
		t.Error("it is on before anybody looked")
	}
	s.Learn(now)
	if s.May(now[0]) == nil || !s.Tools[0].Changed {
		t.Error("it is on again")
	}
	s.Learn(tools("send_http1_request")) // back to what it was
	if s.May(tools("send_http1_request")[0]) == nil {
		t.Error("changing back switched it on")
	}
	if err := s.Allow("send_http1_request", true); err != nil || s.May(tools("send_http1_request")[0]) != nil {
		t.Error(err)
	}
	s.Learn(nil)
	s.Learn(tools("send_http1_request")) // gone, and back
	if s.May(tools("send_http1_request")[0]) == nil {
		t.Error("a tool that came back is on")
	}
}

func TestTheSettingsOfBurpAreNeverAllowed(t *testing.T) {
	never := []string{
		"output_project_options", "output_user_options", "set_project_options", "set_user_options", "set_task_execution_engine_state",
		"set_proxy_intercept_state", "get_active_editor_contents", "set_active_editor_contents",
	}
	s := burp()
	s.Learn(tools(never...))
	for i, n := range never {
		if s.Allow(n, true) == nil || s.SetLabel(n, action.Intrusive, true) == nil {
			t.Errorf("%s can be changed", n)
		}
		s.Tools[i].Allowed = true // as if somebody edited the file
		if x, _ := s.Tool(n); s.May(mcp.Tool{Name: n, Hash: x.Hash}) == nil {
			t.Errorf("%s is allowed", n)
		}
	}
}

func TestLabels(t *testing.T) {
	s := burp()
	s.Learn(tools("send_http1_request", "send_to_intruder", "something_new", "get_proxy_http_history", "create_repeater_tab"))
	for _, n := range []string{"send_http1_request", "send_to_intruder", "create_repeater_tab"} {
		if err := s.SetLabel(n, action.Passive, true); err == nil || errors.Is(err, ErrLower) {
			t.Errorf("%s became passive: %v", n, err)
		}
	}
	if err := s.SetLabel("send_http1_request", action.Intrusive, false); err != nil {
		t.Error(err)
	}
	for _, sure := range []bool{false, true} {
		if err := s.SetLabel("send_http1_request", action.Active, sure); errors.Is(err, ErrLower) == sure {
			t.Error(sure, err)
		}
		if err := s.SetLabel("something_new", action.Passive, sure); errors.Is(err, ErrLower) == sure {
			t.Error(sure, err)
		}
	}
	if s.SetLabel("get_proxy_http_history", "harmless", true) == nil || s.SetLabel("nothing", action.Active, true) == nil {
		t.Error("nonsense was taken")
	}
	if (Tool{Label: "harmless"}).Risk() != action.Active || (Tool{}).Risk() != action.Active {
		t.Error("a tool without a label is not active")
	}
}

func TestCheck(t *testing.T) {
	for change, ok := range map[string]bool{
		"": true, "http://localhost:9876/mcp": true, "http://10.0.0.5:9876/mcp": false, "https://burp.example.com/mcp": false,
		"http://127.0.0.1:9876/mcp ": false,
	} {
		s := burp()
		if change != "" {
			s.Address = change
		}
		if err := s.Check(); (err == nil) != ok {
			t.Errorf("%q: %v", change, err)
		}
	}
	for _, s := range []Server{
		{}, {ID: "x", Name: "x", Preset: "nmap", Address: "https://a.test"}, {ID: "x", Name: "\x1b[2J", Preset: Other, Address: "https://a.test"},
		{ID: "x", Name: "x", Preset: Other}, {ID: "x", Name: "x", Preset: Other, Address: "https://a.test", Command: []string{"a"}},
	} {
		if s.Check() == nil {
			t.Errorf("%+v is fine", s)
		}
	}
	for _, p := range Presets() {
		if x := About(p); x.Title == "" || x.About == "" {
			t.Errorf("%s has no words", p)
		}
	}
}

func TestToken(t *testing.T) {
	word := strings.Repeat("ab1", 8)
	if err := SaveToken("k", word); err != nil {
		t.Fatal(err)
	}
	s := burp()
	s.TokenID = "k"
	if at, err := s.At(); err != nil || at.Token != word || at.Older != "http://127.0.0.1:9876/" {
		t.Errorf("%v", err)
	}
	if err := ForgetToken("k"); err != nil {
		t.Error(err)
	}
	if _, err := s.At(); err == nil {
		t.Error("it connects without its token")
	}
	if SaveToken("k", "a b") == nil || SaveToken("k", "") == nil {
		t.Error("odd tokens are taken")
	}
}
