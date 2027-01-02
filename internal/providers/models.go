package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Model is one the key can use, with what the service says about it.
type Model struct {
	Name   string
	Title  string // a readable name beside it, if there is one
	Window int    // tokens it reads at once. 0 if the service does not say
	Most   int    // tokens it writes at most. 0 if the service does not say
	Price  Price
	Abilities
}

const (
	maxList  = 8 << 20
	maxName  = 300 // bytes. A longer one is no name
	maxTitle = 120 // characters
	maxCount = 1_000_000_000
)

// Models asks a service for its models. Nothing about the operator's work is sent.
func (p Provider) Models(ctx context.Context) ([]Model, error) {
	key, err := p.ReadKey()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Address+"/models", nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "rogue")
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	client := Client()
	defer client.CloseIdleConnections()
	res, err := client.Do(r)
	if err != nil {
		return nil, Explain(0, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, Explain(res.StatusCode, nil)
	}
	return readModels(io.LimitReader(res.Body, maxList))
}

// facts are the fields of one JSON object. Each is read by itself, so that a
// strange one is only missing and spoils nothing else.
type facts map[string]json.RawMessage

// readModels reads a list in "data", as OpenAI writes it, or a bare list, as
// Together does.
func readModels(from io.Reader) ([]Model, error) {
	broken := errors.New("the service did not answer with a list of models. Check the address, which often ends in /v1")
	var all json.RawMessage
	if json.NewDecoder(from).Decode(&all) != nil {
		return nil, broken
	}
	if all = bytes.TrimSpace(all); all[0] == '{' {
		var in facts
		if json.Unmarshal(all, &in) != nil {
			return nil, broken
		}
		if all = in["data"]; all == nil {
			return nil, nil
		}
	}
	var list []json.RawMessage
	if json.Unmarshal(all, &list) != nil {
		return nil, broken
	}
	var out []Model
	for _, one := range list {
		if m, ok := readModel(one); ok {
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b Model) int { return strings.Compare(a.Name, b.Name) })
	return once(out), nil
}

// once leaves each name in the list once. If the service says two things about a
// model, none of them is certain.
func once(list []Model) []Model {
	var out []Model
	for _, m := range list {
		last := len(out) - 1
		if last < 0 || out[last].Name != m.Name {
			out = append(out, m)
		} else if out[last] != m {
			out[last] = Model{Name: m.Name, Price: Price{Why: unclear}}
		}
	}
	return out
}

func readModel(raw json.RawMessage) (m Model, ok bool) {
	var f facts
	if json.Unmarshal(raw, &f) != nil {
		return m, false
	}
	m.Name = f.text("id")
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > maxName {
		return m, false
	}
	m.Title = strings.TrimSpace(f.text("name"))
	if m.Title == "" {
		m.Title = strings.TrimSpace(f.text("display_name")) // Together
	}
	if t := []rune(m.Title); len(t) > maxTitle {
		m.Title = string(t[:maxTitle]) + "…"
	}
	if m.Title == m.Name {
		m.Title = ""
	}
	// OpenRouter and Together, Vercel and Groq, vLLM, Mistral, Experiential Labs, DeepInfra.
	m.Window = max(f.count("context_length"), f.count("context_window"), f.count("max_model_len"), f.count("max_context_length"), f.count("context_window_tokens"), f.inside("metadata").count("context_length"))
	if f.count("context_window") > 0 {
		m.Most = max(f.count("max_tokens"), f.count("max_completion_tokens")) // Vercel, Groq
	}
	if n := f.count("maximum_output_tokens"); n > 0 { // Experiential Labs
		m.Most = n
	}
	if top := f.inside("top_provider"); top != nil { // OpenRouter
		if n := top.count("context_length"); n > 0 && n < m.Window {
			m.Window = n // the model could read more than the one who runs it lets it
		}
		m.Most = top.count("max_completion_tokens")
	}
	if f.has(inputCost, outputCost) {
		m.Price = experiential(m.Name, f)
	} else {
		m.Price = readPrice(m.Name, f["pricing"])
	}
	m.Abilities = readAbilities(f)
	return m, true
}

// text is a field that holds text, or nothing.
func (f facts) text(name string) (s string) {
	if json.Unmarshal(f[name], &s) != nil {
		return ""
	}
	return s
}

// count is a field that holds a number of tokens, or 0.
func (f facts) count(name string) int {
	n, err := strconv.ParseFloat(string(f[name]), 64)
	if err != nil || n < 1 || n > maxCount || n != math.Trunc(n) {
		return 0
	}
	return int(n)
}

// inside is a field that holds more fields, or nil.
func (f facts) inside(name string) (in facts) {
	if json.Unmarshal(f[name], &in) != nil {
		return nil
	}
	return in
}
