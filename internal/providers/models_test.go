package providers

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

func read(t *testing.T, body string) []Model {
	t.Helper()
	list, err := readModels(strings.NewReader(body))
	if err != nil {
		t.Fatalf("%v in %.200s", err, body)
	}
	return list
}

// Each shape is written as the service documents it.
func TestDocumentedShapes(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want Model
	}{
		"OpenRouter": {`{"data":[{"id":"openai/gpt-4","canonical_slug":"openai/gpt-4","name":"GPT-4","created":1692901234,"context_length":8192,
			"architecture":{"modality":"text->text"},"per_request_limits":null,"pricing":{"completion":"0.00006","image":"0","prompt":"0.00003","request":"0"},
			"top_provider":{"context_length":8192,"is_moderated":true,"max_completion_tokens":4096}}],"links":{"next":null},"total_count":1}`,
			Model{Name: "openai/gpt-4", Title: "GPT-4", Window: 8192, Most: 4096, Price: Price{Known: true, In: 30, Out: 60}}},
		"OpenRouter, long requests": {`{"data":[{"id":"a","context_length":1000000,"pricing":{"prompt":"0.0000025","completion":"0.000015",
			"overrides":[{"completion":"0.00002","min_prompt_tokens":200000,"prompt":"0.000005"}]},"top_provider":{"context_length":null,"max_completion_tokens":null,"is_moderated":false}}]}`,
			Model{Name: "a", Window: 1000000, Price: Price{Known: true, In: 5, Out: 20, UpTo: true}}},
		"OpenRouter, some hours cost less": {`{"data":[{"id":"a","pricing":{"prompt":"0.000001","completion":"0.000002","overrides":[{"utc_start":100,"utc_end":400,"utc_days":["monday"],"prompt":"0.0000005"}]}}]}`,
			Model{Name: "a", Price: Price{Known: true, In: 1, Out: 2, UpTo: true}}},
		"OpenRouter, thinking costs more": {`{"data":[{"id":"a","pricing":{"prompt":"0.000001","completion":"0.000002","internal_reasoning":"0.000003","input_cache_read":"0.0000001","web_search":"0.01","discount":0.5}}]}`,
			Model{Name: "a", Price: Price{Known: true, In: 1, Out: 3, UpTo: true}}},
		"OpenRouter, a router": {`{"data":[{"id":"openrouter/auto","name":"Auto Router","context_length":2000000,"pricing":{"prompt":"-1","completion":"-1"}}]}`,
			Model{Name: "openrouter/auto", Title: "Auto Router", Window: 2000000, Price: Price{Why: varies}}},
		"OpenRouter, free": {`{"data":[{"id":"some/model:free","pricing":{"prompt":"0","completion":"0","request":"0","image":"0"}}]}`,
			Model{Name: "some/model:free", Price: Price{Known: true}}},
		"Vercel": {`{"object":"list","data":[{"id":"maker/large","object":"model","owned_by":"maker","name":"Large","context_window":200000,"max_tokens":64000,"type":"language",
			"pricing":{"input":"0.000003","output":"0.000015","input_cache_read":"0.0000003","input_cache_write":"0.00000375"}}]}`,
			Model{Name: "maker/large", Title: "Large", Window: 200000, Most: 64000, Price: Price{Known: true, In: 3, Out: 15}}},
		"Vercel, tiers": {`{"data":[{"id":"a","context_window":1000000,"max_tokens":65536,"pricing":{"input":"0.00000125","output":"0.00001",
			"input_tiers":[{"cost":"0.00000125","min":0,"max":200001},{"cost":"0.0000025","min":200001}],"output_tiers":[{"cost":"0.00001","min":0,"max":200001},{"cost":"0.000015","min":200001}]}}]}`,
			Model{Name: "a", Window: 1000000, Most: 65536, Price: Price{Known: true, In: 2.5, Out: 15, UpTo: true}}},
		"Vercel, the highest tier first": {`{"data":[{"id":"a","pricing":{"input":"0.000001","output":"0.000002","output_tiers":[{"cost":"0.000009","min":0},{"cost":"0.000004","min":5}]}}]}`,
			Model{Name: "a", Price: Price{Known: true, In: 1, Out: 9, UpTo: true}}},
		"Groq": {`{"object":"list","data":[{"id":"llama","object":"model","created":1693721698,"owned_by":"Meta","active":true,"context_window":8192,"public_apps":null}]}`,
			Model{Name: "llama", Window: 8192}},
		"Groq, with a price": {`{"object":"list","data":[{"id":"org/llama","object":"model","owned_by":"Org","active":true,"context_window":131072,"max_completion_tokens":65536,"name":"Llama","context_length":131072,"max_output_length":65536,
			"input_modalities":["text","image"],"output_modalities":["text"],"supported_features":["tools","json_mode"],"pricing":{"prompt":"0.00000015","completion":"0.0000006","image":"0","request":"0","input_cache_read":"0.000000075"}}]}`,
			Model{Name: "org/llama", Title: "Llama", Window: 131072, Most: 65536, Price: Price{Known: true, In: 0.15, Out: 0.6}, Abilities: Abilities{Chats: Yes, Tools: Yes, Thinks: No, Pictures: Yes}}},
		"Groq, speech": {`{"data":[{"id":"voice","output_modalities":["speech"],"pricing":{"prompt":"0.00002","image":"0","request":"0"}}]}`,
			Model{Name: "voice", Price: Price{Why: unclear}, Abilities: Abilities{Chats: No}}},
		"OpenRouter, abilities": {`{"data":[{"id":"a","architecture":{"input_modalities":["text"],"output_modalities":["text","image"]},"supported_parameters":["tools","reasoning","top_p"]}]}`,
			Model{Name: "a", Abilities: Abilities{Chats: Yes, Tools: Yes, Thinks: Yes, Pictures: No}}},
		"Experiential Labs": {`{"object":"list","data":[{"id":"plain","object":"model","owned_by":"x","uncensored":true,"supports_completions":true,"supports_tools":false,"supports_reasoning":null,"supports_image_input":false,
			"context_window_tokens":200000,"maximum_output_tokens":32000,"input_cost_per_million_tokens_usd":0.225,"output_cost_per_million_tokens_usd":0.9,
			"data_policy":{"zdr":false,"zdr_on_request":true,"no_training":true,"providers":[]},
			"pricing":{"input_nano_usd_per_million_tokens":225000000,"output_nano_usd_per_million_tokens":900000000,"reasoning_nano_usd_per_million_tokens":null,"cached_input_nano_usd_per_million_tokens":1,"long_context":null,"priority":{"x":1}}}]}`,
			Model{Name: "plain", Window: 200000, Most: 32000, Price: Price{Known: true, In: 0.225, Out: 0.9}, Abilities: Abilities{Uncensored: true, Chats: Yes, Tools: No, Pictures: No, Forgets: No, OnRequest: true, NoTraining: Yes}}},
		"Experiential Labs, long requests": {`{"data":[{"id":"a","input_cost_per_million_tokens_usd":2,"output_cost_per_million_tokens_usd":10,"pricing":{"input_nano_usd_per_million_tokens":2000000000,
			"output_nano_usd_per_million_tokens":10000000000,"long_context":{"input_threshold_tokens":272001,"input_nano_usd_per_million_tokens":4000000000,"output_nano_usd_per_million_tokens":15000000000,"reasoning_nano_usd_per_million_tokens":16000000000}}}]}`,
			Model{Name: "a", Price: Price{Known: true, In: 4, Out: 16, UpTo: true}}},
		"Experiential Labs, for each second": {`{"data":[{"id":"a","input_cost_per_million_tokens_usd":null,"output_cost_per_million_tokens_usd":null,"pricing":{"input_nano_usd_per_million_tokens":null,"units":{"kind":"audio_second","rates":{}}}}]}`,
			Model{Name: "a", Price: Price{Why: byPiece}}},
		"Experiential Labs, free": {`{"data":[{"id":"a:free","input_cost_per_million_tokens_usd":0,"output_cost_per_million_tokens_usd":0.0,"pricing":{"input_nano_usd_per_million_tokens":0,"output_nano_usd_per_million_tokens":0}}]}`,
			Model{Name: "a:free", Price: Price{Known: true}}},
		// A bare list. Its documentation of this field does not name the unit.
		"Together": {`[{"id":"org/chat","object":"model","created":0,"type":"chat","display_name":"Chat","context_length":131072,"pricing":{"base":0,"finetune":0,"hourly":0,"input":0.3,"output":0.3}}]`,
			Model{Name: "org/chat", Title: "Chat", Window: 131072, Price: Price{Why: unclear}}},
		"Mistral": {`{"object":"list","data":[{"id":"m","object":"model","name":null,"max_context_length":32768}]}`, Model{Name: "m", Window: 32768}},
		"DeepInfra": {`{"object":"list","data":[{"id":"m","metadata":{"description":"x","pricing":{"input_tokens":0.1},"context_length":131072,"max_tokens":131072}}]}`,
			Model{Name: "m", Window: 131072}},
		"vLLM": {`{"object":"list","data":[{"id":"m","object":"model","owned_by":"vllm","root":"m","parent":null,"max_model_len":32768}]}`, Model{Name: "m", Window: 32768}},
	} {
		if got := read(t, c.body); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s:\n%+v, not\n%+v", name, got, c.want)
		}
	}
}

func TestPricesAreExact(t *testing.T) {
	for text, want := range map[string]float64{"0.0000001": 0.1, "0.00000007": 0.07, "0.00000015": 0.15, "1e-7": 0.1, "1.5E-06": 1.5, "0.000000000001": 0.000001, "0.01": 10_000, "3e-6": 3} {
		got := readPrice("m", json.RawMessage(fmt.Sprintf(`{"prompt":%q,"completion":%q}`, text, text)))
		if got != (Price{Known: true, In: want, Out: want}) {
			t.Errorf("%s: %+v", text, got)
		}
	}
}

func TestUnclearPricesAreNotKnown(t *testing.T) {
	bad := []string{`"-1"`, `"-0.000001"`, `"-0"`, `"+1"`, `""`, `" "`, `"abc"`, `"NaN"`, `"nan"`, `"Infinity"`, `"inf"`, `"1/3"`, `"0x1p-20"`, `"1_0"`, `"0,000001"`, `"$0.000001"`, `"0.000001 "`,
		`"1e999999999"`, `"1e-999999999"`, `"0.0100001"`, `"3.00"`, `"15"`, `null`, `true`, `[]`, `{}`, `["0.000001"]`, `0.000001`, `3`, `1e-7`, `"0"`, `"0.000"`, `"0e5"`, `"٣"`, `"` + strings.Repeat("9", 500) + `"`}
	good := `"0.000001"`
	try := func(pricing string) {
		t.Helper()
		if got := readPrice("m", json.RawMessage(pricing)); got.Known || got.In != 0 || got.Out != 0 {
			t.Errorf("%.200s became %+v", pricing, got)
		}
	}
	for _, b := range bad {
		for _, names := range [][2]string{{"prompt", "completion"}, {"input", "output"}} {
			for _, side := range [][2]string{{b, good}, {good, b}, {b, b}} {
				try(fmt.Sprintf(`{%q:%s,%q:%s}`, names[0], side[0], names[1], side[1]))
			}
			try(fmt.Sprintf(`{%q:%s}`, names[0], b))
		}
		if b == `"0"` || b == `"0.000"` || b == `"0e5"` { // a longer request may cost less
			continue
		}
		try(`{"input":"0.000001","output":"0.000002","input_tiers":[{"cost":` + b + `}]}`)
		try(`{"prompt":"0.000001","completion":"0.000002","overrides":[{"min_prompt_tokens":1,"completion":` + b + `}]}`)
	}
	for _, p := range []string{
		`{"prompt":"0.000001"}`, `{"completion":"0.000001"}`, `{"input":"0.000001"}`, `{"output":"0.000001"}`, `{"hourly":1}`, `{}`, `null`, `[]`, `"0.01"`, `7`,
		`{"prompt":"0.000001","output":"0.000001"}`, `{"prompt":"0.000001","completion":"0.000001","input":"1","output":"1"}`, // two shapes at once
		`{"Prompt":"0.000001","Completion":"0.000001"}`,
		`{"prompt":"0.000001","completion":"0.000001","request":"0.002"}`, `{"input":"0.000001","output":"0.000001","request":0.002}`, `{"prompt":"0.000001","completion":"0.000001","request":"?"}`,
		`{"prompt":"0.000001","completion":"0.000001","per_second":"0.1"}`, `{"input":"0.000001","output":"0.000001","minimum":5}`,
		`{"prompt":"0.000001","completion":"0.000001","discount":-2}`, `{"prompt":"0.000001","completion":"0.000001","discount":{"a":1}}`,
		`{"prompt":"0.000001","completion":"0.000001","overrides":"yes"}`, `{"prompt":"0.000001","completion":"0.000001","overrides":[7]}`,
		`{"prompt":"0.000001","completion":"0.000001","overrides":[{"request":"0.1"}]}`,
		`{"input":"0.000001","output":"0.000001","output_tiers":{"cost":"0.1"}}`, `{"input":"0.000001","output":"0.000001","output_tiers":[{"min":1}]}`, `{"input":"0.000001","output":"0.000001","output_tiers":["0.00001"]}`,
		`{"input":0.3,"output":0.3}`, `{"input_tokens":0.1,"output_tokens":0.2}`, `{"prompt_text_token_price":20000,"completion_text_token_price":100000}`,
	} {
		try(p)
	}
	for pricing, why := range map[string]string{`{"prompt":"0","completion":"0"}`: zeroPrice, `{"prompt":"0.000001","completion":"0.000001","request":"0.002"}`: perCall, `{"prompt":"-1","completion":"-1"}`: varies,
		`{"input":"0.000001","output":"0.000001","seat":"1"}`: moreFees, `{"input":3,"output":15}`: unclear, `null`: ""} {
		if got := readPrice("m", json.RawMessage(pricing)); got.Why != why {
			t.Errorf("%s: %q", pricing, got.Why)
		}
	}
}

func TestUnclearPricesByTheMillion(t *testing.T) {
	try := func(in, out, pricing, why string) {
		t.Helper()
		body := fmt.Sprintf(`{"data":[{"id":"m","input_cost_per_million_tokens_usd":%s,"output_cost_per_million_tokens_usd":%s,"pricing":%s}]}`, in, out, pricing)
		if got := read(t, body)[0].Price; got != (Price{Why: why}) {
			t.Errorf("%s became %+v", body, got)
		}
	}
	for _, bad := range []string{`-1`, `"3"`, `true`, `[]`, `{}`, `10001`, `1e999999999`, `null`} {
		try(bad, "2", "null", unclear)
		try("2", bad, "null", unclear)
	}
	try("0", "0", "null", zeroPrice)
	try("1", "0", "null", zeroPrice)
	try("null", "null", "null", "")
	try("1", "2", `"cheap"`, unclear)
	try("1", "2", `{"input_nano_usd_per_million_tokens":"1000000000"}`, unclear)
	try("1", "2", `{"long_context":7}`, unclear)
	try("1", "2", `{"long_context":{"output_nano_usd_per_million_tokens":-5}}`, unclear)
	try("1", "2", `{"request_nano_usd":5}`, moreFees)
	try("1", "2", `{"long_context":{"request_nano_usd":5}}`, moreFees)
}

// A strange answer about what a model can do is no answer.
func TestStrangeAbilities(t *testing.T) {
	m := read(t, `{"data":[{"id":"a","uncensored":"yes","supports_tools":1,"supports_reasoning":"no","supports_completions":[],"data_policy":[true],"supported_features":"tools","input_modalities":[1],"output_modalities":null,"architecture":"x"}]}`)[0]
	if m != (Model{Name: "a"}) {
		t.Errorf("%+v", m)
	}
}

// One strange model must not spoil the others, or show anything of its own.
func TestStrangeModels(t *testing.T) {
	list := read(t, `{"data":[7,null,"x",[],{},{"id":5},{"id":""},{"id":"  "},{"id":"`+strings.Repeat("a", 301)+`"},
		{"id":"b","name":7,"context_length":"8192","max_model_len":{},"pricing":"cheap","top_provider":3,"metadata":[1]},
		{"id":"c","context_length":-5,"context_window":1.5,"max_tokens":1e99,"top_provider":{"max_completion_tokens":-1}},
		{"id":"d","context_length":99999999999},{"id":"e","name":"`+strings.Repeat("ü", 500)+`"},{"id":"good","context_length":2e5},
		{"id":"twice","pricing":{"prompt":"0.000009","completion":"0.000009"}},{"id":"twice","pricing":{"prompt":"0.000001","completion":"0.000001"}},{"id":"same"},{"id":"same"}]}`)
	got := map[string]Model{}
	for _, m := range list {
		got[m.Name] = m
	}
	if len(list) != 7 || len(got) != 7 || got["good"].Window != 200000 || got["twice"].Price != (Price{Why: unclear}) {
		t.Errorf("%+v", list)
	}
	for _, name := range []string{"b", "c", "d"} {
		if m := got[name]; m.Window != 0 || m.Most != 0 || m.Price.Known || m.Title != "" {
			t.Errorf("%+v", m)
		}
	}
	if n := len([]rune(got["e"].Title)); n != maxTitle+1 {
		t.Errorf("a title of %d letters", n)
	}
	for _, body := range []string{"", "<html>", "7", `"x"`, `{"data":7}`, `{"data":{"id":"a"}}`, `{"data":[`} {
		if _, err := readModels(strings.NewReader(body)); err == nil || !strings.Contains(err.Error(), "list of models") {
			t.Errorf("%s: %v", body, err)
		}
	}
	if list := read(t, `{"error":"no"}`); list != nil {
		t.Errorf("%+v", list)
	}
}

func TestTakingAModel(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	large := Model{Name: "large", Window: 200_000, Most: 64_000, Price: Price{Known: true, In: 3, Out: 15, UpTo: true}}
	var p Provider
	p.Take(large, now)
	if !p.Priced || p.In != 3 || p.Out != 15 || !p.UpTo || p.PriceFrom != FromService || p.PriceAt != now || p.Window != 200_000 || p.WindowFrom != FromService || p.Most != 64_000 {
		t.Fatalf("%+v", p)
	}
	dearer := large
	dearer.Window, dearer.Price = 100_000, Price{Known: true, In: 4, Out: 20}
	q := p
	if q.Take(dearer, later); q.In != 4 || q.Out != 20 || q.UpTo || q.PriceAt != later || q.Window != 100_000 {
		t.Errorf("a new price: %+v", q)
	}
	if q.Take(Model{Name: "large"}, later); q.Priced || q.In != 0 || q.PriceFrom != "" || q.Most != 0 || q.Window != 100_000 {
		t.Errorf("no price any more: %+v", q)
	}

	// What was only looked at is not typed.
	q = p
	q.TypeIn(3, later)
	q.TypeOut(15, later)
	q.TypeWindow(200_000)
	if q != p {
		t.Errorf("%+v", q)
	}
	q.TypeIn(1, later)
	if q.PriceFrom != Typed || q.UpTo || q.PriceAt != later {
		t.Errorf("%+v", q)
	}
	q.TypeWindow(50_000)
	if q.Take(dearer, later); q.In != 1 || q.Out != 15 || q.PriceFrom != Typed || q.Window != 50_000 || q.WindowFrom != Typed {
		t.Errorf("typed values were overwritten: %+v", q)
	}
	q.Limits = Limits{Requests: 5, At: now}
	if q.Take(Model{Name: "small"}, later); q.Priced || q.In != 0 || q.Out != 0 || q.Limits.Known() || q.Most != 0 {
		t.Errorf("another model kept the price of the first: %+v", q)
	}
	p.TakeNamed("mine", []Model{large}, later)
	if p.Model != "mine" || p.Priced || p.Window != 0 || p.Most != 0 {
		t.Errorf("%+v", p)
	}
	p.TakeNamed("large", []Model{large}, later)
	if before := p; !p.Priced {
		t.Error("a typed name that is on the list")
	} else if p.TakeNamed("large", nil, later); p != before {
		t.Errorf("without a list: %+v", p)
	}
}

// A file from before Rogue kept where a price comes from.
func TestOldProviders(t *testing.T) {
	old := `{"id":"A","address":"https://api.example.com/v1","model":"m","key_from":"none","window":64000,"priced":true,"in":3,"out":15,"job_limit":5,"month_limit":40,"job_tokens":1000000,"tested":"2026-12-01T10:00:00Z","default":true}`
	var p Provider
	if err := json.Unmarshal([]byte(old), &p); err != nil || p.Check() != nil {
		t.Fatal(err, p.Check())
	}
	if b, _ := json.Marshal(p); string(b) != old {
		t.Errorf("it was saved as %s", b)
	}
	p.Take(Model{Name: "m", Window: 100_000, Price: Price{Known: true, In: 1, Out: 1}}, time.Now())
	if p.In != 3 || p.Out != 15 || p.Window != 64_000 {
		t.Errorf("what was typed long ago was overwritten: %+v", p)
	}
}

func TestReadLimits(t *testing.T) {
	const requests, tokens = "x-ratelimit-limit-requests", "x-ratelimit-limit-tokens"
	h := http.Header{}
	h.Set(requests, "14400")
	h.Set(tokens, "18000")
	h.Set("x-ratelimit-remaining-tokens", "17997")
	if got := ReadLimits(h); got != (Limits{Requests: 14400, Tokens: 18000}) {
		t.Errorf("%+v", got)
	}
	for _, bad := range []string{"", "0", "-5", "+5", "007", "1.5", "1e9", "1,000", "10 per minute", "\x1b[31m9", "９", "9999999999999", "NaN", "5, 5", " 5"} {
		if got := ReadLimits(http.Header{"X-Ratelimit-Limit-Requests": {bad}, "X-Ratelimit-Limit-Tokens": {"5"}}); got != (Limits{Tokens: 5}) {
			t.Errorf("%q: %+v", bad, got)
		}
	}
	if got := ReadLimits(http.Header{"X-Ratelimit-Limit-Requests": {"5", "6"}}); got.Known() {
		t.Errorf("two answers: %+v", got)
	}
}

func TestCheckRefusesWhatSwitchesALimitOff(t *testing.T) {
	p := Provider{Address: "https://api.example.com/v1", Model: "m", KeyFrom: NoKey}
	p.Fill()
	for _, change := range []func(*Provider){func(p *Provider) { p.In = math.NaN() }, func(p *Provider) { p.Out = math.NaN() }, func(p *Provider) { p.Most = 100 }, func(p *Provider) { p.Most = -1 }} {
		q := p
		if change(&q); q.Check() == nil {
			t.Errorf("%+v passed", q)
		}
	}
}
