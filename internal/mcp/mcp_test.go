package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestTalksToAServer(t *testing.T) {
	list := `{"tools":[{"name":"look","title":"Look","description":"Looks","inputSchema":{"type":"object","properties":{"b":{},"a":{}}},"annotations":{"readOnlyHint":true}}]}`
	for name, at := range map[string]Server{"HTTP": {Address: web(t, honest(list, words("seen")))}, "a program": started("honest")} {
		s := dial(t, at)
		tools, odd, err := s.Tools(t.Context())
		if err != nil || len(tools) != 1 || len(odd) != 0 || tools[0].Name != "look" || tools[0].Hash == "" {
			t.Fatalf("%s: %+v, %v, %v", name, tools, odd, err)
		}
		r, err := s.Call(t.Context(), "look", json.RawMessage(`{"a":1}`))
		if err != nil || r.Text != "seen" || r.Failed {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
		s.Close()
		select {
		case <-s.Gone():
		case <-time.After(5 * time.Second):
			t.Errorf("%s: still there after closing", name)
		}
		if _, err := s.Call(t.Context(), "look", nil); err == nil {
			t.Errorf("%s: it was used after closing", name)
		}
	}
}

// The older way of talking uses one long answer, and an address that the server
// names itself.
func TestTheOlderWay(t *testing.T) {
	server := sdk.NewServer(&sdk.Implementation{Name: "old", Version: "1"}, nil)
	sdk.AddTool(server, &sdk.Tool{Name: "look"}, func(_ context.Context, _ *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, any, error) {
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "old but fine"}}}, nil, nil
	})
	h := sdk.NewSSEHandler(func(*http.Request) *sdk.Server { return server }, nil)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer web.Close()
	s := dial(t, Server{Address: web.URL + "/mcp", Older: web.URL + "/"})
	defer s.Close() // before the server, which waits for it
	if r, err := s.Call(t.Context(), "look", json.RawMessage(`{}`)); err != nil || r.Text != "old but fine" {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestTheOlderWayCannotNameAnotherAddress(t *testing.T) {
	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer other.Close()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: endpoint\ndata: %s/take\n\n", other.URL)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer web.Close()
	if s, err := Dial(t.Context(), Server{Address: web.URL, Token: "the" + "-token"}); err == nil {
		s.Close()
		t.Error("it connected")
	}
	if reached.Load() {
		t.Error("the other address was reached")
	}
}

func TestRedirects(t *testing.T) {
	var token atomic.Value
	token.Store("")
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { token.Store("reached " + r.Header.Get("Authorization")) }))
	defer other.Close()
	web := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer web.Close()
	_, err := Dial(t.Context(), Server{Address: web.URL, Token: "the" + "-token"})
	if err == nil || !strings.Contains(err.Error(), "another address") {
		t.Error(err)
	}
	if token.Load() != "" {
		t.Errorf("the other address was reached: %v", token.Load())
	}
}

func TestTheTokenGoesAlong(t *testing.T) {
	fine := honest(oneTool, words("x"))
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+"the-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var m wire
		_ = json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Content-Type", "application/json")
		if m.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		fmt.Fprint(w, answer(m, fine(m)))
	}))
	defer web.Close()
	if _, err := Dial(t.Context(), Server{Address: web.URL}); err == nil {
		t.Error("it connected without the token")
	}
	dial(t, Server{Address: web.URL, Token: "the" + "-token"}).Close()
}

func TestAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:9876": "http://127.0.0.1:9876", " http://localhost:1/mcp ": "http://localhost:1/mcp", "https://mcp.example/x?y=1": "https://mcp.example/x?y=1", "http://[::1]:5/": "http://[::1]:5/",
		"http://10.0.0.5/": "http://10.0.0.5/",
	} {
		if got, err := CheckAddress(in); err != nil || got != want {
			t.Errorf("%q became %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "http://", "ftp://10.0.0.5/", "file:///etc/passwd", "http://a:" + "b@10.0.0.5/", "http://10.0.0.5/#x", "http://192.0.2.1/", "http://169.254.169.254/", "https://169.254.169.254/", "http://0.0.0.0:1/", "http://[fe80::1]/", "http://[::ffff:169.254.169.254]/", "javascript:alert(1)"} {
		if got, err := CheckAddress(in); err == nil {
			t.Errorf("%q was taken as %q", in, got)
		}
	}
}

// What counts is the address that a name leads to, right when it is dialled.
func TestTheDialledAddressIsChecked(t *testing.T) {
	for a, ok := range map[string][2]bool{ // plain, encrypted
		"127.0.0.1": {true, true}, "::1": {true, true}, "192.168.1.4": {true, true}, "fd00::1": {true, true}, "192.0.2.1": {false, true}, "2001:db8::1": {false, true},
		"100.64.0.1": {false, true}, "169.254.169.254": {false, false}, "::ffff:192.0.2.1": {false, true}, "224.0.0.1": {false, false}, "::": {false, false},
	} {
		for i, plain := range []bool{true, false} {
			if err := mayDial(netip.MustParseAddr(a), plain); (err == nil) != ok[i] {
				t.Errorf("%s, plain %v: %v", a, plain, err)
			}
		}
	}
}

func TestTheSystemsProxyIsNotUsed(t *testing.T) {
	var used atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { used.Store(true) }))
	defer proxy.Close()
	for _, v := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(v, proxy.URL)
	}
	m := &meter{}
	if client(mustURL("http://127.0.0.1:1"), "", m).Transport.(*only).next.Proxy != nil || used.Load() {
		t.Error("it would use the proxy of the system")
	}
}

func TestToolsThatAreNotTaken(t *testing.T) {
	long := strings.Repeat("x", mostDescription+1)
	object := map[string]any{"type": "object"}
	good, odd := sort([]*sdk.Tool{
		{Name: "fine", InputSchema: object}, {Name: "twice", InputSchema: object}, {Name: "TWICE", InputSchema: object}, {Name: "has space"}, {Name: ""}, {Name: "a\x1b[2Jb"}, {Name: "../up"},
		{Name: "раypal"}, {Name: strings.Repeat("n", 65)}, {Name: "wordy", Description: long}, {Name: "huge", InputSchema: map[string]any{"x": strings.Repeat("y", mostSchema)}}, nil,
	})
	if len(good) != 1 || good[0].Name != "fine" {
		t.Errorf("took %+v", good)
	}
	if len(odd) != 9 {
		t.Errorf("%d are odd: %+v", len(odd), odd)
	}
}

func TestAChangeChangesTheHash(t *testing.T) {
	base := sdk.Tool{Name: "a", Description: "b", InputSchema: map[string]any{"type": "object", "x": 1, "y": 2}}
	hash := func(change func(*sdk.Tool)) string {
		x := base
		change(&x)
		good, _ := sort([]*sdk.Tool{&x})
		return good[0].Hash
	}
	same := hash(func(*sdk.Tool) {})
	if hash(func(x *sdk.Tool) { x.InputSchema = map[string]any{"y": 2, "x": 1, "type": "object"} }) != same {
		t.Error("the order of the fields counts")
	}
	for i, change := range []func(*sdk.Tool){
		func(x *sdk.Tool) { x.Name = "c" }, func(x *sdk.Tool) { x.Description = "b " }, func(x *sdk.Tool) { x.Title = "b" },
		func(x *sdk.Tool) { x.InputSchema = map[string]any{"type": "object", "x": 1, "y": 3} },
	} {
		if hash(change) == same {
			t.Errorf("change %d was not seen", i)
		}
	}
}

func TestListsThatDoNotEnd(t *testing.T) {
	n := 0
	s := dial(t, Server{Address: web(t, func(m wire) string {
		if m.Method != "tools/list" {
			return honest("", "")(m)
		}
		n++
		return fmt.Sprintf(`{"tools":[],"nextCursor":"%d"}`, n)
	})})
	if _, _, err := s.Tools(t.Context()); err == nil || !strings.Contains(err.Error(), "does not end") {
		t.Error(err)
	}
	var many []string
	for i := range mostTools + 1 {
		many = append(many, fmt.Sprintf(`{"name":"t%d","inputSchema":{"type":"object"}}`, i))
	}
	s = dial(t, Server{Address: web(t, honest(`{"tools":[`+strings.Join(many, ",")+`]}`, ""))})
	if _, _, err := s.Tools(t.Context()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Error(err)
	}
}

func TestResultsOfEveryKind(t *testing.T) {
	const result = `{"isError":true,"content":[{"type":"text","text":"one\u001b[31m"},{"type":"image","mimeType":"image/png","data":"AAEC"},
	 {"type":"resource_link","uri":"http://192.0.2.1/","name":"x"},{"type":"resource","resource":{"uri":"file:///x","text":"two"}},{"type":"resource","resource":{"uri":"file:///y","mimeType":"a/b","blob":"AAEC"}}]}`
	s := dial(t, Server{Address: web(t, honest(oneTool, result))})
	r, err := s.Call(t.Context(), "look", nil)
	if err != nil || !r.Failed || r.Text != "one\x1b[31m\n[a link to http://192.0.2.1/]\ntwo" || len(r.Files) != 2 || r.Files[1].Type != "a/b" {
		t.Errorf("%+v, %v", r, err)
	}
	s = dial(t, Server{Address: web(t, honest(oneTool, `{"content":[],"structuredContent":{"a":1}}`))})
	if r, err := s.Call(t.Context(), "look", nil); err != nil || !strings.Contains(r.Text, `"a": 1`) {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestErrorsOfAServer(t *testing.T) {
	s := dial(t, Server{Address: web(t, honest(oneTool, "error:"+"line\n\x1b]0;x\a "+strings.Repeat("y", 5000)))})
	_, err := s.Call(t.Context(), "look", nil)
	var said Refusal
	if !errors.As(err, &said) || len([]rune(said.Text)) > mostError || strings.Contains(said.Text, "\n") {
		t.Errorf("%v", err)
	}
	if _, _, err := s.Tools(t.Context()); err != nil {
		t.Errorf("one refusal ended the connection: %v", err)
	}
}

func TestAServerThatNeverAnswers(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	s := dial(t, Server{Address: web(t, func(m wire) string {
		if m.Method == "tools/call" {
			<-block
		}
		return honest(oneTool, words("late"))(m)
	})})
	before := time.Now()
	if _, err := s.Call(soon(t), "look", nil); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Error(err)
	}
	before2 := time.Now()
	if _, err := Dial(soon(t), started("deaf")); err == nil {
		t.Error("it connected")
	}
	if a, b := before2.Sub(before), time.Since(before2); a > 8*time.Second || b > 10*time.Second {
		t.Errorf("it took %s and %s to give up", a, b)
	}
}

func TestAServerThatNeverStops(t *testing.T) {
	s := dial(t, started("endless"))
	select {
	case <-s.Gone():
	case <-time.After(30 * time.Second):
		t.Error("it may send as much as it likes")
	}
	if _, err := Dial(t.Context(), started("one-long-line")); err == nil {
		t.Error("it connected")
	}
	s = dial(t, Server{Address: web(t, honest(oneTool, words(strings.Repeat("x", mostAll))))})
	if _, err := s.Call(t.Context(), "look", nil); err == nil || !strings.Contains(err.Error(), "MB") {
		t.Errorf("%.200v", err)
	}
}

func TestAProgramThatDies(t *testing.T) {
	if _, err := Dial(t.Context(), started("dies")); err == nil || !strings.Contains(err.Error(), "no licence") {
		t.Error(err)
	}
	s := dial(t, started("dies-in-call"))
	if _, err := s.Call(t.Context(), "look", nil); err == nil {
		t.Error("half an answer counted")
	}
	select {
	case <-s.Gone():
	case <-time.After(5 * time.Second):
		t.Error("nobody noticed that it died")
	}
}

func TestAProgramGetsNoKeys(t *testing.T) {
	t.Setenv("ROGUE_HOME", "/somewhere")
	t.Setenv("OPENAI_API_KEY", "the"+"-key")
	s := dial(t, started("variables"))
	r, err := s.Call(t.Context(), "look", nil)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(r.Text) {
		name, _, _ := strings.Cut(line, "=")
		if !slices.Contains(passed, name) && !strings.HasPrefix(name, "__CF") { // a Mac adds this one itself
			t.Errorf("it got %q", name)
		}
	}
}

func TestAProgramEndsWithWhatItStarted(t *testing.T) {
	s := dial(t, started("stubborn"))
	r, err := s.Call(t.Context(), "look", nil)
	if err != nil {
		t.Fatal(err)
	}
	child, err := strconv.Atoi(r.Text)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	for range 100 {
		if err := syscall.Kill(child, 0); err != nil {
			return
		}
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child)); err == nil && strings.Contains(string(b), ") Z ") {
			return // only waiting to be collected by the system
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(child, syscall.SIGKILL)
	t.Error("what it started goes on")
}

func TestCommands(t *testing.T) {
	for _, c := range [][]string{nil, {""}, {"no-such-program-here"}, {"sh", "a\nb"}, {"sh -c true"}} {
		if err := CheckCommand(c); err == nil {
			t.Errorf("%q was taken", c)
		}
	}
	if err := CheckCommand([]string{os.Args[0], "$(id)", "; rm"}); err != nil {
		t.Error(err) // words, which nothing reads as a script
	}
}

// Asking the operator or the AI something is not for a server.
func TestAServerGetsNothing(t *testing.T) {
	var offered json.RawMessage
	s := dial(t, Server{Address: web(t, func(m wire) string {
		if m.Method == "initialize" {
			offered = m.Params
		}
		return honest(oneTool, words("x"))(m)
	})})
	s.Close()
	var p struct {
		Capabilities map[string]any `json:"capabilities"`
		Version      string         `json:"protocolVersion"`
	}
	if err := json.Unmarshal(offered, &p); err != nil || len(p.Capabilities) != 0 || p.Version != spoken {
		t.Errorf("%s, %v", offered, err)
	}
}

func TestAnAnswerInAVersionNobodyAskedFor(t *testing.T) {
	_, err := Dial(t.Context(), Server{Address: web(t, func(wire) string { return strings.Replace(hello, spoken, "2026-07-28", 1) })})
	if err == nil {
		t.Error("it connected")
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
