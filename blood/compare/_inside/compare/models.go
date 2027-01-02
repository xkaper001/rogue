package main

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"strings"

	"github.com/xkaper001/rogue/internal/providers"
)

func init() {
	tasks = append(tasks,
		task{name: "models", steady: true, inputs: modelLists, answers: func(in []string) []string {
			list, err := providers.ReadModels(in[0])
			if err != nil {
				return []string{"error"}
			}
			out := []any{}
			for _, m := range list {
				p, a := m.Price, m.Abilities
				out = append(out, m.Name, m.Title, m.Window, m.Most, p.Known, exactly(p.In), exactly(p.Out), p.UpTo, p.Why,
					a.Uncensored, int(a.Chats), int(a.Tools), int(a.Thinks), int(a.Pictures), int(a.Forgets), a.OnRequest, int(a.NoTraining))
			}
			return []string{row(out...)}
		}, known: func(in []string, _, got string) string {
			if got == "error" && strings.HasPrefix(strings.TrimSpace(in[0]), "null") {
				return "null with something behind it is no list for Blood, and an empty one for Go"
			}
			return ""
		}},
		task{name: "limits", steady: true, inputs: limitHeaders, answers: func(in []string) []string {
			h := http.Header{}
			for i, name := range []string{"X-Ratelimit-Limit-Requests", "X-Ratelimit-Limit-Tokens"} {
				if in[i] != "-" {
					h[name] = strings.Split(in[i], "\n")
				}
			}
			l := providers.ReadLimits(h)
			return []string{row(l.Requests, l.Tokens)}
		}})
}

// exactly writes a price so that two different ones never look the same.
func exactly(v float64) string { return fmt.Sprint(math.Float64bits(v)) }

// Numbers as a service could write them, good and bad.
var amounts = []string{`"0.000001"`, `"0.0000025"`, `"0.00000007"`, `"1e-7"`, `"1.5E-06"`, `"3e+0"`, `"0.01"`, `"0.0100001"`, `"0.00999999999999999999"`, `"0"`, `"0.000"`, `"0e5"`, `"-1"`, `"-0"`, `""`, `"abc"`, `"NaN"`, `"Infinity"`, `"1/3"`,
	`"0x1p-20"`, `"1_0"`, `"$1"`, `"0.000001 "`, `"1e999"`, `"1e-99"`, `"٣"`, `"\u0030.00001"`, `null`, `true`, `false`, `[]`, `{}`, `["0.000001"]`, `0`, `0.0`, `3`, `0.3`, `1e-7`, `10000`, `10000.0000001`, `2000000000`, `225000000`, `-5`, `1E2`, `"0.1234567890123456789012345678901234567"`, `"00.00001"`, `"999999999999"`}

// Every name that means something, and some that do not.
var priceNames = []string{"prompt", "completion", "internal_reasoning", "request", "overrides", "discount", "input", "output", "input_tiers", "output_tiers", "image", "audio", "web_search", "input_cache_read", "cached_input_x", "cache_y", "seat", "hourly", "units",
	"long_context", "flex", "priority", "off_peak", "input_nano_usd_per_million_tokens", "output_nano_usd_per_million_tokens", "reasoning_nano_usd_per_million_tokens", "Prompt", "min_prompt_tokens"}

var modelNames = []string{"name", "display_name", "context_length", "context_window", "max_model_len", "max_context_length", "context_window_tokens", "max_tokens", "max_completion_tokens", "maximum_output_tokens", "top_provider", "metadata", "pricing", "uncensored",
	"supports_completions", "supports_tools", "supports_reasoning", "supports_image_input", "data_policy", "supported_features", "supported_parameters", "input_modalities", "output_modalities", "architecture", "input_cost_per_million_tokens_usd", "output_cost_per_million_tokens_usd"}

func modelLists(m *maker) [][]string {
	n := 30000
	if os.Getenv("MORE") != "" {
		n = 500000
	}
	var seeds []string
	for _, s := range fromTests("providers") {
		if strings.Contains(s, `"id"`) && len(s) < 4000 {
			seeds = append(seeds, s)
		}
	}
	pick := func(list []string) string { return list[m.rnd.IntN(len(list))] }
	amount := func() string { // more often a good one than not
		if m.rnd.IntN(3) > 0 {
			return amounts[m.rnd.IntN(7)]
		}
		return pick(amounts)
	}
	object := func(fields ...string) string { return "{" + strings.Join(fields, ",") + "}" }
	field := func(name, value string) string { return `"` + name + `":` + value }
	pricing := func() string {
		one, two := "prompt", "completion"
		if m.rnd.IntN(2) == 0 {
			one, two = "input", "output"
		}
		fields := []string{field(one, amount()), field(two, amount())}
		for range m.rnd.IntN(3) {
			switch m.rnd.IntN(3) {
			case 0:
				fields = append(fields, field("overrides", "["+object(field(pick([]string{"prompt", "completion", "seat", "min_prompt_tokens"}), amount()))+"]"))
			case 1:
				fields = append(fields, field(pick([]string{"input_tiers", "output_tiers"}), "["+object(field("cost", amount()), field("min", "0"))+","+object(field("cost", amount()))+"]"))
			default:
				fields = append(fields, field(pick(priceNames), amount()))
			}
		}
		return object(fields...)
	}
	million := func() string {
		return pick([]string{"0.225", "0.9", "2", "10", "0", "0.0", "1e1", "10000", "10001", "-1", `"3"`, "null"})
	}
	nano := func() string {
		fields := []string{}
		for range m.rnd.IntN(4) {
			fields = append(fields, field(priceNames[len(priceNames)-9+m.rnd.IntN(7)], pick([]string{"225000000", "900000000", "2000000000", "1", "0", "null", "-5", `"1"`, "1e9"})))
		}
		return object(fields...)
	}
	value := func() string {
		return pick([]string{"8192", "200000", "2e5", "1.5", "-5", "0", "1000000000", "1000000001", "99999999999", "1e99", `"8192"`, "null", "true", "false", `"x"`, `" Name "`, `"m"`, "[]", "{}", `["text","image"]`, `["tools","reasoning"]`, `["text",1]`, `["tools",null]`,
			`{"context_length":4096,"max_completion_tokens":1024}`, `{"context_length":9e5}`, `{"zdr":true,"no_training":false}`, `{"zdr":false,"zdr_on_request":true}`, `{"input_modalities":["image"],"output_modalities":["text"]}`, `"\ud83d\ude00\ud83d"`, `"é\u00e9"`})
	}
	for range n {
		var list []string
		for range 1 + m.rnd.IntN(3) {
			fields := []string{field("id", pick([]string{`"m"`, `"m"`, `"m:free"`, `"a/b"`, `"Z"`, `"\u00e9"`, `" "`, "5"}))}
			switch m.rnd.IntN(3) {
			case 0:
				fields = append(fields, field("pricing", pricing()))
			case 1:
				fields = append(fields, field("input_cost_per_million_tokens_usd", million()), field("output_cost_per_million_tokens_usd", million()), field("pricing", nano()))
			}
			for range m.rnd.IntN(4) {
				fields = append(fields, field(pick(modelNames), value()))
			}
			list = append(list, object(fields...))
		}
		all := "[" + strings.Join(list, ", ") + "]"
		if m.rnd.IntN(4) > 0 {
			all = `{"data": ` + all + "}"
		}
		seeds = append(seeds, all)
	}
	bits := append([]string{"{", "}", "[", "]", ",", ":", "\"", "null", " ", "\n", "\\", "-", ".", "e", "E", "+", "0", "00", "\x00", "\xff", "\u00a0", "\ufeff", "{}", `"data"`, `"id":"m",`, `"id"`}, amounts...)
	return each(append(seeds, m.more(seeds, n, bits...)...))
}

func limitHeaders(m *maker) [][]string {
	values := []string{"-", "14400", "18000", "1", "0", "-5", "+5", "007", "1.5", "1e9", "1,000", "10 per minute", "\x1b[31m9", "９", "999999999999", "9999999999999", "NaN", "5, 5", " 5", "5 ", "5\n6", "", "5\n"}
	var out [][]string
	for _, a := range values {
		for _, b := range values {
			out = append(out, []string{a, b})
		}
	}
	return out
}
