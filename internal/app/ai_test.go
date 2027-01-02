package app_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

// From the list of a service to a limit in dollars, over HTTP. Nothing but the
// list and the test message is ever asked for.
func TestAPriceFromTheServiceLimitsTheSpending(t *testing.T) {
	w, ws := withAgent(t)
	w.App.Connect, w.App.ModelList = nil, nil
	var asked []string
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.String())
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(rw, `{"data":[{"id":"dear","context_length":100000,"pricing":{"prompt":"0.001","completion":"0.002"},"top_provider":{"max_completion_tokens":4000}}]}`)
			return
		}
		rw.Header().Set("x-ratelimit-limit-tokens", "18000")
		rw.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(rw, `data: {"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"ready","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`+"\n\n"+
			`data: {"id":"1","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110}}`+"\n\ndata: [DONE]\n\n")
	}))
	defer s.Close()
	ctx := t.Context()
	p := app.AI{ID: "one", Address: s.URL + "/v1"}
	must(t, w.App.SetKey(&p, ""))
	list, err := w.App.AIModels(ctx, p)
	must(t, err)
	p.Take(list[0], time.Now())
	limits, err := w.App.TestAI(ctx, p)
	must(t, err)
	if limits != (app.AILimits{Tokens: 18000}) {
		t.Errorf("%+v", limits)
	}
	if got := strings.Join(asked, ", "); got != "GET /v1/models, POST /v1/chat/completions" {
		t.Error(got)
	}
	if dollars, _, err := w.App.Spent(); err != nil || dollars != 0.12 { // 100 at $1000 and 10 at $2000 for a million
		t.Errorf("%v %v", dollars, err)
	}
	p.Fill()
	p.MonthLimit = 0.1
	must(t, w.App.SaveAI(p))
	asked = nil
	must(t, ws.Say(ctx, "", "hello"))
	if v := until(t, ws, still); !strings.Contains(v.Problem, "for this month") || len(asked) != 0 {
		t.Errorf("%q, asked %q", v.Problem, asked)
	}
}

// A file from before Rogue kept where a price comes from.
func TestAnOldListOfAIs(t *testing.T) {
	w, ws := withAgent(t)
	old := `[{"id":"A","address":"https://api.example.com/v1","model":"m","key_from":"none","window":64000,"priced":true,"in":3,"out":15,"job_limit":5,"month_limit":40,"job_tokens":1000000,"tested":"2026-12-01T10:00:00Z","default":true}]`
	must(t, os.WriteFile(filepath.Join(os.Getenv("ROGUE_HOME"), "ai.json"), []byte(old), 0o600))
	list, err := w.App.AIs()
	must(t, err)
	if len(list) != 1 || !list[0].Priced || list[0].In != 3 || list[0].Window != 64_000 || list[0].PriceFrom != "" || list[0].Limits.Known() || list[0].Most != 0 {
		t.Fatalf("%+v", list)
	}
	w.AI.Says("Hello.")
	must(t, ws.Say(t.Context(), "", "hi"))
	if v := until(t, ws, still); v.Problem != "" {
		t.Error(v.Problem)
	}
	if dollars, _, err := w.App.Spent(); err != nil || dollars != 0.0045 {
		t.Errorf("%v %v", dollars, err)
	}
}

func TestDollars(t *testing.T) {
	for in, want := range map[string]float64{"3": 3, "$2.50": 2.5, " 0,15 ": 0.15, "0": 0} {
		if got, err := app.Dollars(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "nan", "NaN", "inf", "-1", "1e9", "cheap"} { // "nan" would switch every limit off
		if got, err := app.Dollars(in); err == nil {
			t.Errorf("%q passed as %v", in, got)
		}
	}
}
