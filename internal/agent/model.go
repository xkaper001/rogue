// Package agent plans and explains. It is the only package that talks to an AI
// service, and the only one that knows the library for it.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"charm.land/fantasy"
	"charm.land/fantasy/providers/openai"
	"charm.land/fantasy/providers/openaicompat"

	"github.com/xkaper001/rogue/internal/providers"
)

// Role says who wrote a message.
type Role string

// The roles.
const (
	FromRogue    Role = "system"
	FromOperator Role = "user"
	FromAgent    Role = "assistant"
)

// Message is one part of a conversation.
type Message struct {
	Role    Role
	Text    string
	Calls   []Call   // what the agent wants to do, in its own messages
	Results []Result // what came of the calls of the message before
}

// Call is a tool the agent wants to use.
type Call struct{ ID, Tool, Input string }

// Result is the answer to a call.
type Result struct {
	ID, Text string
	Failed   bool
}

// Tool describes a tool to the model.
type Tool struct {
	Name, Help string
	Fields     map[string]any // JSON schema of each field
	Required   []string
}

// Request is one call to a model.
type Request struct {
	Messages []Message
	Tools    []Tool
	Most     int64 // tokens it may write
}

// Reply is what the model wrote.
type Reply struct {
	Text    string
	Calls   []Call
	In, Out int64 // tokens
	Cut     bool  // it ran out of room

	Limits providers.Limits // only in the answer to a test
}

// Model is an AI model.
type Model interface {
	// Send gives each piece of text to onText as it arrives.
	Send(ctx context.Context, r Request, onText func(string)) (Reply, error)
}

// ErrBusy means that trying again later may work.
var ErrBusy = errors.New("the AI service is busy")

type service struct {
	model    fantasy.LanguageModel
	thinking string
	most     int64 // tokens it writes at most, or 0
}

// Connect makes the model of a provider. It sends nothing yet.
func Connect(p providers.Provider) (Model, error) {
	key, err := p.ReadKey()
	if err != nil {
		return nil, err
	}
	made, err := openaicompat.New(openaicompat.WithBaseURL(p.Address), openaicompat.WithAPIKey(key), openaicompat.WithUserAgent("rogue"),
		openaicompat.WithHTTPClient(plainClient{providers.Client(), key}))
	if err != nil {
		return nil, err
	}
	m, err := made.LanguageModel(context.Background(), p.Model)
	if err != nil {
		return nil, err
	}
	return &service{m, p.Thinking, int64(p.Most)}, nil
}

// plainClient sends only the headers Rogue means to send. The library reads keys
// and other settings from the environment by itself, and those may belong to
// another service.
type plainClient struct {
	*http.Client
	key string
}

func (c plainClient) Do(r *http.Request) (*http.Response, error) {
	r.Header = http.Header{"Content-Type": {"application/json"}, "Accept": r.Header["Accept"], "User-Agent": {"rogue"}}
	if c.key != "" {
		r.Header.Set("Authorization", "Bearer "+c.key)
	}
	res, err := c.Client.Do(r)
	if w, ok := r.Context().Value(watching{}).(*watch); ok && err == nil && res.StatusCode == http.StatusOK {
		w.see(providers.ReadLimits(res.Header))
	}
	return res, err
}

// watch notes the limits in the answer to one request. It travels with that
// request, so others at the same time have nothing to do with it, and without
// it nobody looks at a header.
type watch struct {
	mu   sync.Mutex
	seen providers.Limits
}

type watching struct{}

func (w *watch) see(l providers.Limits) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen = l
}

func (w *watch) limits() providers.Limits {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen
}

func (s *service) Send(ctx context.Context, r Request, onText func(string)) (Reply, error) {
	call := fantasy.Call{Prompt: prompt(r.Messages)}
	if s.most > 0 && r.Most > s.most {
		r.Most = s.most // the service would refuse more
	}
	if r.Most > 0 {
		call.MaxOutputTokens = &r.Most
	}
	for _, t := range r.Tools {
		fields := t.Fields
		if fields == nil {
			fields = map[string]any{}
		}
		call.Tools = append(call.Tools, fantasy.FunctionTool{Name: t.Name, Description: t.Help, InputSchema: map[string]any{
			"type": "object", "properties": fields, "required": append([]string{}, t.Required...),
		}})
	}
	if s.thinking != "" {
		effort := openai.ReasoningEffort(s.thinking)
		call.ProviderOptions = openaicompat.NewProviderOptions(&openaicompat.ProviderOptions{ReasoningEffort: &effort})
	}
	parts, err := s.model.Stream(ctx, call)
	if err != nil {
		return Reply{}, explain(ctx, err)
	}
	var out Reply
	var text strings.Builder
	finished := false
	for p := range parts {
		switch p.Type {
		case fantasy.StreamPartTypeTextDelta:
			text.WriteString(p.Delta)
			if onText != nil {
				onText(p.Delta)
			}
		case fantasy.StreamPartTypeToolCall:
			out.Calls = append(out.Calls, Call{p.ID, p.ToolCallName, p.ToolCallInput})
		case fantasy.StreamPartTypeFinish:
			finished = true
			out.In, out.Out = p.Usage.InputTokens+p.Usage.CacheReadTokens+p.Usage.CacheCreationTokens, p.Usage.OutputTokens
			out.Cut = p.FinishReason == fantasy.FinishReasonLength
		case fantasy.StreamPartTypeError:
			err = p.Error
		}
	}
	out.Text = text.String()
	switch {
	case ctx.Err() != nil:
		return out, ctx.Err()
	case err != nil:
		return out, explain(ctx, err)
	case !finished:
		return out, errors.Join(ErrBusy, errors.New("the AI service stopped in the middle of its answer"))
	}
	return out, nil
}

func prompt(messages []Message) (out fantasy.Prompt) {
	for _, m := range messages {
		var parts []fantasy.MessagePart
		if m.Text != "" {
			parts = append(parts, fantasy.TextPart{Text: m.Text})
		}
		for _, c := range m.Calls {
			input := c.Input
			if !json.Valid([]byte(input)) { // services refuse a conversation with a broken call in it
				input = "{}"
			}
			parts = append(parts, fantasy.ToolCallPart{ToolCallID: c.ID, ToolName: c.Tool, Input: input})
		}
		if len(parts) > 0 {
			out = append(out, fantasy.Message{Role: fantasy.MessageRole(m.Role), Content: parts})
		}
		var results []fantasy.MessagePart
		for _, r := range m.Results {
			results = append(results, fantasy.ToolResultPart{ToolCallID: r.ID, Output: fantasy.ToolResultOutputContentText{Text: r.Text}})
		}
		if len(results) > 0 {
			out = append(out, fantasy.Message{Role: fantasy.MessageRoleTool, Content: results})
		}
	}
	return out
}

// explain never repeats what the service wrote, because that can hold parts of
// the conversation.
func explain(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var p *fantasy.ProviderError
	if !errors.As(err, &p) {
		return providers.Explain(0, err)
	}
	if p.ContextTooLargeErr {
		return errors.New("the conversation is longer than this model can read. Set how much it reads at once in Settings, AI providers")
	}
	plain := providers.Explain(p.StatusCode, p.Cause)
	if p.StatusCode == http.StatusOK || plain == nil {
		plain = errors.New("the service stopped with an error")
	}
	if p.IsRetryable() {
		return errors.Join(ErrBusy, plain)
	}
	return plain
}

// Plain is the text of an error without the mark that it may be tried again.
func Plain(err error) string {
	return strings.ReplaceAll(strings.TrimPrefix(err.Error(), ErrBusy.Error()+"\n"), "\n", ": ")
}

// Test sends one short message with nothing about the operator's work in it. It
// also makes sure that the model can use tools, and reads the limits that the
// service writes beside its answer.
func Test(ctx context.Context, m Model) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	w := &watch{}
	r, err := m.Send(context.WithValue(ctx, watching{}, w), Request{Messages: []Message{{Role: FromOperator, Text: "This is a connection test. Call the tool named ready."}},
		Tools: []Tool{{Name: "ready", Help: "Shows that you can use tools."}}, Most: 2000}, nil)
	if l := w.limits(); l.Known() {
		r.Limits = l
	}
	if err != nil {
		return r, errors.New(Plain(err))
	}
	if !slices.ContainsFunc(r.Calls, func(c Call) bool { return c.Tool == "ready" }) {
		return r, ErrNoTools
	}
	return r, nil
}

// ErrNoTools means a model answers, but did not use the tool it was asked to.
var ErrNoTools = errors.New("the model answers, but it did not use the tool Rogue asked it to use. The agent needs that. Try another model")
