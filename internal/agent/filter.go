package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/xkaper001/rogue/internal/alias"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/sift"
)

const (
	leftOut = "[excluded]"
	// mostText is the size of one tool result or message, in bytes.
	mostText = 24_000
	// mostRead is how much of one piece of text is looked at.
	mostRead = 1 << 19
)

// source is where a filter learns what to hide.
type source interface {
	Case() *casefile.Case
	Known(ctx context.Context) (scope.Context, error)
	Hider(ctx context.Context, more map[string]string) (*redact.Hider, error)
}

// Filter decides what the AI may see. Everything that goes out passes through
// it, in this order: exclusions, secrets, aliases, size.
type Filter struct {
	find  *scope.Finder
	hider *redact.Hider
	names *alias.Names
}

// NewFilter reads what must be hidden right now. Without the scope or the
// credentials there is no filter, and then nothing is sent.
func NewFilter(ctx context.Context, from source, aiKey string, aliases bool) (*Filter, error) {
	known, err := from.Known(ctx)
	if errors.Is(err, casefile.ErrNoScope) {
		err = nil
	}
	if err != nil {
		return nil, fmt.Errorf("the scope could not be read: %w", err)
	}
	h, err := from.Hider(ctx, map[string]string{"ai": aiKey})
	if err != nil {
		return nil, err
	}
	names, err := alias.New(ctx, from.Case(), known, aliases)
	if err != nil {
		return nil, err
	}
	return &Filter{find: known.Finder(), hider: h, names: names}, nil
}

// Err is the first problem with writing down an alias. After one, nothing may be
// sent.
func (f *Filter) Err() error { return f.names.Err() }

// Shows reports whether a host, a name or a web address may be mentioned.
func (f *Filter) Shows(target string) bool { return len(f.find.Find(target)) == 0 }

// Words cleans something short, such as what the operator typed.
func (f *Filter) Words(ctx context.Context, text string) string {
	text = f.Real(text) // what an old alias stands for may be excluded by now
	if spots := f.find.Find(text); len(spots) > 0 {
		var b strings.Builder
		last := 0
		for _, s := range spots {
			b.WriteString(text[last:s[0]] + leftOut)
			last = s[1]
		}
		text = b.String() + text[last:]
	}
	text, _ = f.hider.Hide(text)
	return f.alias(ctx, redact.Secrets(text))
}

// Output cleans what a tool printed or a file holds, and shortens it.
func (f *Filter) Output(ctx context.Context, text, id string) string {
	return f.short(ctx, f.full(text), id)
}

// full takes out what is excluded and what is secret. A line that names something
// excluded goes, with the lines after it that may belong to it. It needs the
// whole text: a few lines alone no longer say whose port they are about, or that
// they are part of a key.
func (f *Filter) full(text string) string {
	more := len(text) - mostRead
	if more > 0 {
		text = text[:strings.LastIndexByte(text[:mostRead], '\n')+1]
	}
	text, _ = f.hider.Hide(f.lines(text))
	text = redact.Secrets(text)
	if more > 0 {
		text += fmt.Sprintf("[%d more bytes were not read]\n", more)
	}
	return text
}

func (f *Filter) short(ctx context.Context, text, id string) string {
	text, _ = sift.Shorten(text, mostText, id)
	return f.alias(ctx, text)
}

// anyAddress finds a line that is about some machine.
var anyAddress = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{1,4}:[0-9A-Fa-f:]*:[0-9A-Fa-f]{1,4}`)

func (f *Filter) lines(text string) string {
	if f.find.Empty() {
		return text
	}
	var b strings.Builder
	dropping := false
	for line := range strings.Lines(text) {
		switch {
		case len(f.find.Find(line)) > 0:
			if !dropping {
				b.WriteString("[lines about something excluded were left out]\n")
			}
			dropping = true
			continue
		case strings.TrimSpace(line) == "" || anyAddress.MatchString(line):
			dropping = false
		}
		if !dropping {
			b.WriteString(line)
		}
	}
	return b.String()
}

// JSON cleans every text in the input of a tool. The names of the fields stay.
func (f *Filter) JSON(ctx context.Context, input string) string {
	return eachText(input, func(s string) string { return f.Words(ctx, s) })
}

func (f *Filter) alias(ctx context.Context, text string) string { return f.names.Replace(ctx, text) }

// Real puts the real names back, for the operator's screen and for what runs.
func (f *Filter) Real(text string) string { return f.names.Real(text) }

// RealNames turns aliases back into what they stand for.
func RealNames(text string, names map[string]string) string { return alias.Real(text, names) }

// RealJSON does the same inside the input of a tool.
func (f *Filter) RealJSON(input string) string { return eachText(input, f.Real) }

// eachText changes every text in some JSON. Anything else becomes an empty
// object, because it cannot be cleaned piece by piece.
func eachText(input string, change func(string) string) string {
	d := json.NewDecoder(strings.NewReader(input))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil || d.More() {
		return "{}"
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			return change(v)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			out := map[string]any{}
			for k, x := range v {
				out[change(k)] = walk(x)
			}
			return out
		}
		return v
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(walk(v)) != nil {
		return "{}"
	}
	return strings.TrimSuffix(b.String(), "\n")
}

var errNotSent = errors.New("nothing was sent to the AI")

// clean is a model that can only be reached through the filter.
type clean struct {
	Model
	filter func(context.Context) (*Filter, error)
}

// Send cleans every message once more, right before it goes out.
func (c clean) Send(ctx context.Context, r Request, onText func(string)) (Reply, error) {
	f, err := c.filter(ctx)
	if err != nil {
		return Reply{}, errors.Join(errNotSent, err)
	}
	messages := make([]Message, 0, len(r.Messages))
	for _, m := range r.Messages {
		n := Message{Role: m.Role, Text: f.Words(ctx, m.Text)}
		for _, x := range m.Calls {
			n.Calls = append(n.Calls, Call{x.ID, x.Tool, f.JSON(ctx, x.Input)})
		}
		for _, x := range m.Results {
			n.Results = append(n.Results, Result{x.ID, f.Words(ctx, x.Text), x.Failed})
		}
		messages = append(messages, n)
	}
	if err := f.Err(); err != nil {
		return Reply{}, errors.Join(errNotSent, err)
	}
	r.Messages = messages
	return c.Model.Send(ctx, r, onText)
}
