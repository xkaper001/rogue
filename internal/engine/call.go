package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/servers"
)

const (
	callLimit = 5 * time.Minute
	mostInput = 64 << 10 // bytes in the input of a call
)

// Call is a request to use a tool of an MCP server.
type Call struct {
	Server string // its ID
	Tool   string
	Input  map[string]any
}

// CallShown is a call as the operator sees it before they decide.
type CallShown struct {
	Server, Tool, Title string
	Input               string // exactly what is sent
	Covered             bool   // the gateway holds what it sends to the scope
}

// readCall is a call that was read and compared with what its server has now.
type readCall struct {
	session Session
	server  servers.Server
	tool    servers.Tool
	input   json.RawMessage
	text    string // every text in the input, as it is after decoding
	saved   string // the input with secrets hidden
	target  *scope.Target
	effects cmdscan.Effect
	odd     error // why it can never run
}

func (c *readCall) names() []string {
	if c.target == nil || c.target.Host == "" {
		return nil
	}
	return []string{c.target.Host}
}

func (c *readCall) fields() map[string]string {
	return map[string]string{"server": c.server.Name, "tool": c.tool.Name}
}

// readCall finds the tool of a call and reads what it would reach. The server
// must be on and the tool allowed, and neither may have changed.
func (e *Engine) readCall(ctx context.Context, call *Call) (*readCall, error) {
	if call == nil {
		return nil, errors.New("the call is missing")
	}
	input, text, err := normal(call.Input)
	if err != nil {
		return nil, err
	}
	session, s, now, err := e.linkTo(ctx, call.Server)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(now, func(t mcp.Tool) bool { return t.Name == call.Tool })
	if i < 0 {
		return nil, fmt.Errorf("%s has no tool %q", s.Name, call.Tool)
	}
	if err := s.May(now[i]); err != nil {
		return nil, err
	}
	c := &readCall{session: session, server: s, text: text}
	c.tool, _ = s.Tool(call.Tool)
	read := map[servers.Shape]func(map[string]any) (burp.Request, error){servers.HTTP1: burp.HTTP1, servers.HTTP2: burp.HTTP2}[s.Shape(call.Tool)]
	if read != nil {
		r, err := read(input)
		if err != nil {
			c.odd = err
		} else {
			c.target, c.effects = &r.Target, r.Effects
		}
	}
	if c.input, err = plainJSON(input); err != nil {
		return nil, err
	}
	values, err := e.credentials(ctx)
	if err != nil {
		return nil, err
	}
	c.saved, err = hideInput(input, redact.NewHider(e.withTokens(ctx, values)))
	return c, err
}

// normal copies the input, so that what is checked is what is sent, and gathers
// its texts.
func normal(in map[string]any) (map[string]any, string, error) {
	b, err := plainJSON(in)
	if err != nil {
		return nil, "", err
	}
	if len(b) > mostInput {
		return nil, "", fmt.Errorf("the input of a call can have up to %d KB", mostInput>>10)
	}
	out := map[string]any{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&out); err != nil {
		return nil, "", err
	}
	var texts []string
	changeTexts(out, func(s string) string { texts = append(texts, s); return s })
	text := strings.Join(texts, "\n")
	if strings.Contains(strings.ToLower(text), "{{cred") {
		return nil, "", errors.New("a call to a server takes no credentials. Ask the operator to do this step")
	}
	return out, text, nil
}

// withTokens adds the tokens of the servers to what must be hidden. A server gets
// its own, so it could send it back.
func (e *Engine) withTokens(ctx context.Context, values map[string]string) map[string]string {
	list, _ := e.ServersInUse(ctx)
	for _, s := range list {
		if at, err := s.At(); err == nil && at.Token != "" {
			values["token of "+s.Name] = at.Token
		}
	}
	return values
}

// Asked is a call that was suggested or skipped since Rogue opened this
// workspace. What is saved of it has its secrets hidden, so it is not enough.
func (e *Engine) Asked(id int64) (Ask, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ask, ok := e.asked[id]
	return ask, ok
}

func plainJSON(v map[string]any) (json.RawMessage, error) {
	if v == nil {
		v = map[string]any{}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimSpace(b.Bytes()), err
}

// changeTexts goes through every name and text in some JSON, always in the same
// order.
func changeTexts(v any, change func(string) string) any {
	switch v := v.(type) {
	case string:
		return change(v)
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = changeTexts(v[i], change)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		names := make([]string, 0, len(v))
		for k := range v {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			out[change(k)] = changeTexts(v[k], change)
		}
		return out
	}
	return v
}

// hideInput makes the copy of an input that may be written down.
func hideInput(in map[string]any, h *redact.Hider) (string, error) {
	hide := func(s string) string { s, _ = h.Hide(s); return redact.Secrets(s) }
	b, err := plainJSON(changeTexts(in, hide).(map[string]any))
	return hide(string(b)), err
}

// checkCall adds what a call would reach to the request that is decided about.
func (e *Engine) checkCall(_ context.Context, sc scope.Context, out *checked, r *action.Request) error {
	c := out.call
	shape := c.server.Shape(c.tool.Name)
	r.Label, r.Web, r.Covered = c.tool.Risk(), shape != servers.NoShape, c.server.UsesProxy()
	r.Text, r.Effects = c.text, c.effects
	name := c.server.Name + ": " + c.tool.Name + " "
	out.Command, out.saved = name+string(c.input), name+c.saved
	out.Call = &CallShown{Server: c.server.Name, Tool: c.tool.Name, Title: c.server.Title(c.tool.Name), Input: string(c.input), Covered: r.Covered}
	raise := func(v scope.Verdict, why string) {
		if v > r.Verdict {
			r.Verdict = v
			out.Reasons = slices.Insert(out.Reasons, 0, why)
		}
	}
	switch {
	case c.odd != nil:
		raise(scope.Refused, c.odd.Error())
	case c.target != nil:
		d := sc.Check(*c.target)
		if r.Covered {
			d = wholeSite(sc, *c.target, d)
		}
		out.Targets = []cmdscan.Reached{{Target: *c.target, Decision: d}}
		out.Warnings, out.NotTested = append(out.Warnings, d.Warnings...), d.NotTested
		raise(d.Verdict, d.Reason)
	case r.Risk() == action.Passive:
		return nil
	default:
		raise(scope.Unclear, "Rogue cannot tell what this tool of "+c.server.Name+" would reach")
	}
	for _, text := range []string{c.text, unescaped(c.text)} {
		if why, bad := cmdscan.Excluded(text, sc); bad {
			raise(scope.Refused, why)
		}
	}
	if !r.Covered {
		out.Warnings = append(out.Warnings, c.server.Name+" is outside Rogue's firewall. Nothing stops what it sends, so only your answer counts")
	}
	return nil
}

// unescaped undoes the encoding of web addresses, as far as it can.
func unescaped(s string) string {
	parts := strings.Split(s, "%")
	for i := 1; i < len(parts); i++ {
		if p := parts[i]; len(p) >= 2 {
			if c, err := url.PathUnescape("%" + p[:2]); err == nil {
				parts[i] = c + p[2:]
				continue
			}
		}
		parts[i] = "%" + parts[i]
	}
	return strings.Join(parts, "")
}

// runCall makes one call that was checked and agreed to, and saves the result
// before anything reads it.
func (e *Engine) runCall(ctx context.Context, j *job, c checked, h *redact.Hider) {
	end := e.ending(j)
	if err := ctx.Err(); err != nil {
		e.endCall(ctx, end, mcp.Result{}, err)
		return
	}
	if !j.reading && (e.cutOff() || e.vpnHolds()) {
		end(casefile.StateRefused, "the connection or the VPN was lost, so nothing was sent")
		return
	}
	if err := e.c.MoveAction(context.Background(), "rogue", j.id, casefile.StateRunning, ""); err != nil {
		end(casefile.StateFailed, err.Error())
		return
	}
	e.emit(Event{Action: j.id, State: casefile.StateRunning})
	limited, cancel := context.WithTimeoutCause(ctx, c.TimeLimit, errTimeIsUp)
	defer cancel()
	result, missed, err := e.send(limited, c.call, c.request.Risk())
	if saveErr := e.saveResult(j.id, result, err, h); saveErr != nil {
		end(casefile.StateFailed, "the result could not be saved as evidence: "+saveErr.Error())
		return
	}
	if missed {
		end(casefile.StateFailed, Missed)
		e.loseBurp(c.call.server)
		return
	}
	e.endCall(limited, end, result, err)
}

var errTimeIsUp = errors.New("the time limit was reached")

func (e *Engine) endCall(ctx context.Context, end func(casefile.State, string), result mcp.Result, err error) {
	var said mcp.Refusal
	var kept notSent
	switch cause := context.Cause(ctx); {
	case errors.As(err, &kept):
		end(casefile.StateFailed, "nothing was sent: "+kept.Error())
	case err == nil && result.Failed:
		end(casefile.StateFailed, "the server says that it did not work")
	case err == nil:
		end(casefile.StateDone, "")
	case errors.As(err, &said):
		end(casefile.StateFailed, "the server refused it")
	case errors.Is(cause, errClosing):
		end(casefile.StateInterrupted, cause.Error())
	case errors.Is(cause, errTimeIsUp):
		end(casefile.StateFailed, "the server did not answer before the time limit")
	case cause != nil:
		end(casefile.StateCancelled, cause.Error())
	default: // it may have done its work or not
		end(casefile.StateInterrupted, "the connection to the server broke, so nobody can tell what it did")
	}
}

// saveResult keeps what a server sent: its text, and each file by itself. What a
// server says when it refuses is a result too.
func (e *Engine) saveResult(id int64, r mcp.Result, err error, h *redact.Hider) error {
	var said mcp.Refusal
	switch {
	case errors.As(err, &said):
		r.Text = said.Text
	case err != nil:
		return nil
	}
	save := func(b []byte, kind string) error {
		_, sensitive := h.Hide(string(b))
		ev, err := evidence.Save(context.Background(), e.c, "rogue", casefile.NewEvidence{
			Kind: casefile.Output, Action: id, Type: kind, Incomplete: r.Cut, Sensitive: sensitive,
		}, bytes.NewReader(b))
		if err == nil {
			e.emit(Event{Action: id, Saved: ev.ID()})
		}
		return err
	}
	if err := save([]byte(r.Text), ""); err != nil {
		return err
	}
	for _, f := range r.Files {
		kind := f.Type
		if kind == "" {
			kind = "unknown"
		}
		if err := save(f.Data, kind); err != nil {
			return err
		}
	}
	shown, _ := h.Hide(r.Text)
	e.emit(Event{Action: id, Stream: "stdout", Text: shown})
	return nil
}
