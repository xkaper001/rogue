package providers

import (
	"bytes"
	"encoding/json"
	"math/big"
	"regexp"
	"strings"
)

// Price is what a service says that a model costs. The spending limit counts
// with it, so a price that is not certain is not known.
type Price struct {
	Known   bool
	In, Out float64 // dollars for a million tokens
	UpTo    bool    // the highest of several prices
	Why     string  // why it is not known although the service says something, in Rogue's words
}

// Why a price is not known.
const (
	unclear   = "the service writes it in a way that Rogue does not know"
	varies    = "it depends on the model that the service picks for each request"
	perCall   = "the service also takes a fee for each request, which Rogue does not count"
	moreFees  = "the service also charges for something that Rogue does not count"
	zeroPrice = "the service writes 0, but does not say that the model is free"
)

// Dollars for a million tokens. Nothing costs more, so the unit must be another.
const highestPrice = 10_000

// The two shapes whose documentation gives the unit: text, in dollars for one
// token. Any other shape is not a price, however likely its numbers look. The
// pages and dates are in docs/05-agent-and-decisions.md.
//
//	OpenRouter: prompt, completion, internal_reasoning, request, overrides, discount
//	Vercel:     input, output, input_tiers, output_tiers
func readPrice(model string, raw json.RawMessage) Price {
	if nothing(raw) {
		return Price{}
	}
	var f facts
	if json.Unmarshal(raw, &f) != nil {
		return Price{Why: unclear}
	}
	router, gateway := f.has("prompt", "completion"), f.has("input", "output")
	switch {
	case router && !gateway:
		return openRouter(model, f)
	case gateway && !router:
		return vercel(f)
	}
	return Price{Why: unclear}
}

func openRouter(model string, f facts) Price {
	if f.text("prompt") == "-1" || f.text("completion") == "-1" {
		return Price{Why: varies}
	}
	if !nothing(f["request"]) {
		return Price{Why: perCall}
	}
	in, out := []json.RawMessage{f["prompt"]}, []json.RawMessage{f["completion"]}
	if raw := f["internal_reasoning"]; !nothing(raw) {
		out = append(out, raw) // thinking is counted as written
	}
	// Prices for long requests, or for some hours of the day.
	if raw, ok := f["overrides"]; ok && !nothing(raw) {
		var more []facts
		if json.Unmarshal(raw, &more) != nil {
			return Price{Why: unclear}
		}
		for _, o := range more {
			if o.others("prompt", "completion", "min_prompt_tokens", "min_unit_index", "utc_days", "utc_start", "utc_end") {
				return Price{Why: moreFees}
			}
			if raw, ok := o["prompt"]; ok {
				in = append(in, raw)
			}
			if raw, ok := o["completion"]; ok {
				out = append(out, raw)
			}
		}
	}
	// A discount makes it cheaper, so it is left out. Below zero it would not.
	if raw := f["discount"]; !nothing(raw) && !decimal.Match(raw) {
		return Price{Why: unclear}
	}
	if f.others("prompt", "completion", "internal_reasoning", "request", "overrides", "discount") {
		return Price{Why: moreFees}
	}
	return highest(in, out, strings.HasSuffix(model, ":free")) // the mark of its free models
}

func vercel(f facts) Price {
	if !nothing(f["request"]) {
		return Price{Why: perCall}
	}
	if f.others("input", "output", "input_tiers", "output_tiers", "request") {
		return Price{Why: moreFees}
	}
	in, ok1 := f.tiers("input")
	out, ok2 := f.tiers("output")
	if !ok1 || !ok2 {
		return Price{Why: unclear}
	}
	return highest(in, out, false)
}

// tiers is a price with those that count for longer requests.
func (f facts) tiers(name string) ([]json.RawMessage, bool) {
	all := []json.RawMessage{f[name]}
	raw := f[name+"_tiers"]
	if nothing(raw) {
		return all, true
	}
	var more []facts
	if json.Unmarshal(raw, &more) != nil {
		return nil, false
	}
	for _, t := range more {
		all = append(all, t["cost"])
	}
	return all, true
}

// highest takes the highest price of each side, so that a limit is reached too
// early rather than too late. One price that cannot be read spoils them all.
func highest(in, out []json.RawMessage, saysFree bool) Price {
	i, several1, ok1 := most(in)
	o, several2, ok2 := most(out)
	limit := big.NewRat(highestPrice, 1)
	if !ok1 || !ok2 || i.Cmp(limit) > 0 || o.Cmp(limit) > 0 {
		return Price{Why: unclear}
	}
	if (i.Sign() == 0 || o.Sign() == 0) && !saysFree {
		return Price{Why: zeroPrice}
	}
	p := Price{Known: true, UpTo: several1 || several2}
	p.In, _ = i.Float64()
	p.Out, _ = o.Float64()
	return p
}

func most(list []json.RawMessage) (top *big.Rat, several, ok bool) {
	for _, raw := range list {
		v, ok := perMillion(raw)
		if !ok {
			return nil, false, false
		}
		switch {
		case top == nil:
			top = v
		case v.Cmp(top) != 0:
			several = true
			if v.Cmp(top) > 0 {
				top = v
			}
		}
	}
	return top, several, true
}

// A long exponent would need a lot of memory, and a sign is never right.
var decimal = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,60})?([eE][-+]?[0-9]{1,2})?$`)

// perMillion reads dollars for one token, written as text, and gives exactly
// the dollars for a million.
func perMillion(raw json.RawMessage) (*big.Rat, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil || !decimal.MatchString(s) {
		return nil, false
	}
	v, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, false
	}
	return v.Mul(v, big.NewRat(1_000_000, 1)), true
}

// nothing reports whether a field is missing, empty or zero.
func nothing(raw json.RawMessage) bool {
	switch raw = bytes.TrimSpace(raw); string(raw) {
	case "", "null", `""`, "[]", "{}":
		return true
	}
	s := strings.Trim(string(raw), `"`)
	if !decimal.MatchString(s) {
		return false
	}
	mantissa, _, _ := strings.Cut(strings.ToLower(s), "e")
	return strings.Trim(mantissa, "0.") == ""
}

func (f facts) has(names ...string) bool {
	for _, n := range names {
		if _, ok := f[n]; ok {
			return true
		}
	}
	return false
}

// What Rogue never sends or asks for: pictures, sound, searches, and keeping a
// text for later. Reading a kept text costs less than the price Rogue counts.
var unused = []string{"image", "audio", "input_audio", "video", "web_search", "input_cache_"}

// others reports whether something is charged that is neither in known nor unused.
func (f facts) others(known ...string) bool {
next:
	for name, raw := range f {
		for _, k := range known {
			if name == k {
				continue next
			}
		}
		for _, u := range unused {
			if strings.HasPrefix(name, u) {
				continue next
			}
		}
		if !nothing(raw) {
			return true
		}
	}
	return false
}
