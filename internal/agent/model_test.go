package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/xkaper001/rogue/internal/providers"
)

// server answers like a service that works like OpenAI's.
func server(t *testing.T, answer func(w http.ResponseWriter, body string, r *http.Request)) providers.Provider {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		answer(w, string(b), r)
	}))
	t.Cleanup(s.Close)
	p := providers.Provider{Address: s.URL + "/v1", Model: "made-up", KeyFrom: providers.NoKey}
	p.Fill()
	return p
}

func stream(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, c := range chunks {
		_, _ = io.WriteString(w, "data: "+c+"\n\n")
	}
}

const usage = `{"id":"1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":8,"total_tokens":128}}`

func TestSend(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "key-of-another-service")
	t.Setenv("OPENAI_ORG_ID", "someone")
	var body string
	var header http.Header
	p := server(t, func(w http.ResponseWriter, b string, r *http.Request) {
		body, header = b, r.Header
		stream(w, `{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"Look"}}]}`,
			`{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"ing."}}]}`,
			`{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"list_ports","arguments":"{\"host\":"}}]}}]}`,
			`{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"10.0.0.5\"}"}}]}}]}`,
			`{"id":"1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, usage, "[DONE]")
	})
	p.Thinking = "low"
	m, err := Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	var live strings.Builder
	got, err := m.Send(context.Background(), Request{Most: 500, Tools: []Tool{{Name: "list_ports", Help: "Lists ports.", Fields: map[string]any{"host": map[string]any{"type": "string"}}}},
		Messages: []Message{{Role: FromRogue, Text: "rules"}, {Role: FromOperator, Text: "hello"},
			{Role: FromAgent, Text: "ok", Calls: []Call{{"c0", "case_summary", "not json"}}, Results: []Result{{ID: "c0", Text: "a summary"}}}}},
		func(s string) { live.WriteString(s) })
	if err != nil {
		t.Fatal(err)
	}
	if got.Text != "Looking." || live.String() != "Looking." || len(got.Calls) != 1 || got.Calls[0] != (Call{"c1", "list_ports", `{"host":"10.0.0.5"}`}) || got.In != 120 || got.Out != 8 || got.Cut {
		t.Errorf("%+v, live %q", got, live.String())
	}
	if !json.Valid([]byte(body)) {
		t.Fatal(body)
	}
	for _, want := range []string{`"rules"`, `"hello"`, `"a summary"`, `"tool_call_id":"c0"`, `"reasoning_effort":"low"`, `"list_ports"`} {
		if !strings.Contains(strings.ReplaceAll(body, `": `, `":`), want) {
			t.Errorf("%s is not in %s", want, body)
		}
	}
	if strings.Contains(body, "not json") {
		t.Error("a broken call was sent back to the service")
	}
	// Keys and settings for other services stay on this computer.
	for name, v := range header {
		if strings.Contains(strings.Join(v, " "), "key-of-another-service") || strings.HasPrefix(strings.ToLower(name), "openai") || strings.HasPrefix(name, "X-Stainless") {
			t.Errorf("sent %s: %s", name, v)
		}
	}
}

func TestSendProblems(t *testing.T) {
	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter)
		want   string
		busy   bool
	}{
		"key": {func(w http.ResponseWriter) {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"message":"SECRET-ECHO"}}`)
		}, "did not accept the key", false},
		"busy":   {func(w http.ResponseWriter) { w.WriteHeader(429) }, "busy", true},
		"broken": {func(w http.ResponseWriter) { w.WriteHeader(500); _, _ = io.WriteString(w, "SECRET-ECHO") }, "problem of its own", true},
		"half way": {func(w http.ResponseWriter) {
			stream(w, `{"id":"1","choices":[{"index":0,"delta":{"content":"Half"}}]}`, `{"error":{"message":"SECRET-ECHO"}}`)
		}, "stopped", false},
	} {
		t.Run(name, func(t *testing.T) {
			tries := 0
			m, err := Connect(server(t, func(w http.ResponseWriter, _ string, _ *http.Request) { tries++; c.answer(w) }))
			if err != nil {
				t.Fatal(err)
			}
			_, err = m.Send(context.Background(), Request{Messages: []Message{{Role: FromOperator, Text: "hello"}}}, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "SECRET-ECHO") {
				t.Errorf("%v", err)
			}
			if c.busy != errors.Is(err, ErrBusy) {
				t.Errorf("may be tried again: %v", !c.busy)
			}
			if tries != 1 {
				t.Errorf("%d tries. The agent counts and pays for each one, so the library must not repeat them", tries)
			}
		})
	}
}

func TestStopping(t *testing.T) {
	m, err := Connect(server(t, func(_ http.ResponseWriter, _ string, r *http.Request) { <-r.Context().Done() }))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.Send(ctx, Request{Messages: []Message{{Role: FromOperator, Text: "hello"}}}, nil); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestConnectionTest(t *testing.T) {
	tools := true
	var body string
	p := server(t, func(w http.ResponseWriter, b string, _ *http.Request) {
		body = b
		if tools {
			stream(w, `{"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"ready","arguments":"{}"}}]}}]}`,
				`{"id":"1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, usage, "[DONE]")
			return
		}
		stream(w, `{"id":"1","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":"stop"}]}`, usage, "[DONE]")
	})
	m, err := Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Test(context.Background(), m); err != nil || r.In != 120 {
		t.Errorf("%+v %v", r, err)
	}
	if !strings.Contains(body, "connection test") {
		t.Error(body)
	}
	tools = false
	if _, err := Test(context.Background(), m); !errors.Is(err, ErrNoTools) {
		t.Error(err)
	}
}

// The limits belong to the test message alone, and only two whole numbers of
// what stands beside an answer are ever taken.
func TestLimitsFromTheTest(t *testing.T) {
	requests, tokens, status := "14400", "18000", http.StatusOK
	p := server(t, func(w http.ResponseWriter, _ string, _ *http.Request) {
		w.Header().Set("x-ratelimit-limit-requests", requests)
		w.Header().Set("x-ratelimit-limit-tokens", tokens)
		w.Header().Set("x-ratelimit-reset-requests", "2m59.56s")
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		stream(w, `{"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"ready","arguments":"{}"}}]}}]}`,
			`{"id":"1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, usage, "[DONE]")
	})
	m, err := Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	var all sync.WaitGroup
	for range 8 { // several at once, half of them no test
		all.Go(func() {
			if r, err := Test(t.Context(), m); err != nil || r.Limits != (providers.Limits{Requests: 14400, Tokens: 18000}) {
				t.Errorf("%+v %v", r, err)
			}
		})
		all.Go(func() {
			if r, err := m.Send(t.Context(), Request{Messages: []Message{{Role: FromOperator, Text: "hello"}}}, nil); err != nil || r.Limits.Known() {
				t.Errorf("%+v %v", r, err)
			}
		})
	}
	all.Wait()
	requests, tokens = "many per minute", "-1"
	if r, err := Test(t.Context(), m); err != nil || r.Limits.Known() {
		t.Errorf("%+v %v", r, err)
	}
	requests, status = "5", http.StatusBadRequest
	if r, err := Test(t.Context(), m); err == nil || r.Limits.Known() {
		t.Errorf("%+v %v", r, err)
	}
}

func TestTheLongestAnswerIsKept(t *testing.T) {
	var body string
	p := server(t, func(w http.ResponseWriter, b string, _ *http.Request) {
		body = strings.ReplaceAll(b, `": `, `":`)
		stream(w, `{"id":"1","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":"stop"}]}`, usage, "[DONE]")
	})
	for most, want := range map[int]string{0: "2000", 1024: "1024", 64000: "2000"} {
		p.Most = most
		m, err := Connect(p)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = Test(t.Context(), m) // it uses no tool here
		if !strings.Contains(body, `tokens":`+want+`,`) && !strings.Contains(body, `tokens":`+want+`}`) {
			t.Errorf("with at most %d: %s", most, body)
		}
	}
}
