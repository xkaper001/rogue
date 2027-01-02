package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/parse"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

// maxShown is how much of one piece of evidence is read for a screen.
const maxShown = 4 << 20

// Content is saved evidence as it may be shown.
type Content struct {
	Text   string          // the original, with known credentials hidden
	Hidden bool            // something was hidden
	Cut    bool            // there is more in the file
	Facts  *casefile.Facts // what Rogue reads in it, if it knows the format

	// Secret reports whether a text holds a known credential. Whoever moves the
	// words of Text around asks it again afterwards.
	Secret func(text string) bool
}

// Content reads evidence, after checking that nobody changed it.
func (e *Engine) Content(ctx context.Context, number int64) (Content, error) {
	record, err := e.c.Evidence(ctx, number)
	if err != nil {
		return Content{}, err
	}
	f, err := evidence.Open(ctx, e.c, number)
	if err != nil {
		return Content{}, err
	}
	defer f.Close()
	if record.Type != "" {
		return Content{Text: fmt.Sprintf("This is not text. The server calls it %s, and it has %d bytes. The original is in the evidence folder, as %s.\n", strconv.QuoteToASCII(record.Type), record.Size, record.File)}, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxShown+1))
	if err != nil {
		return Content{}, err
	}
	out := Content{Cut: len(b) > maxShown}
	b = b[:min(len(b), maxShown)]
	values, err := e.credentials(ctx)
	if err != nil {
		return Content{}, err
	}
	h := redact.NewHider(e.withTokens(ctx, values))
	out.Text, out.Hidden = h.Hide(string(b))
	out.Secret = func(text string) bool { _, found := h.Hide(text); return found }
	if out.Cut {
		return out, nil // half a file cannot be read as a format
	}
	var format parse.Format
	text := b
	if record.Action != 0 {
		a, err := e.c.Action(ctx, record.Action)
		if err != nil {
			return out, err
		}
		format = formats[action.Kind(a.Kind)]
	} else if record.Kind == casefile.Import {
		if format, text, err = parse.Sniff(b); err != nil {
			format = ""
		}
	}
	if format == "" {
		return out, nil
	}
	facts := parse.Read(ctx, format, strings.NewReader(string(text)), parse.Hint{})
	facts.Change(func(s string) string { s, _ = h.Hide(s); return s })
	if !facts.Incomplete {
		out.Facts = &facts
	}
	return out, nil
}

// Hider hides every credential of the workspace. Unlike a command, which says
// what is missing, text for the AI or for an export must not go out if one
// cannot be read.
func (e *Engine) Hider(ctx context.Context, more map[string]string) (*redact.Hider, error) {
	values, err := e.credentials(ctx)
	if err != nil {
		return nil, err
	}
	list, err := e.c.Credentials(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if _, ok := values[c.Name]; ok || c.Source != casefile.Keychain {
			continue
		}
		if _, err := keyring.Get(keychainService, c.Reference); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return nil, fmt.Errorf("reading the credential %s, to hide it: %w", c.Name, err)
		}
	}
	if e.savedVPN() != nil {
		if password, err := e.secret(vpn.Password); err == nil {
			values["vpn"] = password
		} else if !errors.Is(err, keyring.ErrNotFound) {
			return nil, err
		}
	}
	maps.Copy(values, more)
	return redact.NewHider(e.withTokens(ctx, values)), nil
}

// Known is the scope with the last known addresses of names. It contacts nobody,
// so it is for hiding and showing, not for deciding what may run.
func (e *Engine) Known(ctx context.Context) (scope.Context, error) {
	rev, err := e.c.CurrentScope(ctx)
	if err != nil {
		return scope.Context{}, err
	}
	last, err := e.c.LastLookups(ctx)
	return scope.Context{Entries: rev.Entries, Lookups: last, ToolsHost: e.hostAddresses()}, err
}

// Ready reports whether tools can start without asking for a password. It never
// waits, not even while a runner starts and somebody types one.
func (e *Engine) Ready() bool {
	now := e.current.Load()
	if now == nil {
		return false
	}
	if r, ok := (*now).(RemoteRunner); ok && !r.Up() {
		return false
	}
	select {
	case <-(*now).Gone():
		return false
	default:
		return true
	}
}

// Prepare starts the part that runs tools, which may ask for a password if the
// context says how. The first action does this by itself if nobody did before.
func (e *Engine) Prepare(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	defer context.AfterFunc(e.ctx, stop)() // Rogue closes, and that waits for this
	if e.cutOff() {                        // signing in again may need a password, which only this may ask for
		if r, ok := e.remoteRunner().(interface{ Again(context.Context) error }); ok {
			if err := r.Again(ctx); err != nil {
				return err
			}
		}
	}
	_, err := e.getRunner(ctx)
	return err
}

// Tools lists the programs on the tools host. Before the runner has started, it
// knows of none.
func (e *Engine) Tools(ctx context.Context) ([]string, error) {
	if !e.Ready() {
		return nil, nil
	}
	e.launch.Lock()
	r := e.runner
	e.launch.Unlock()
	tools, err := r.Inventory(ctx)
	var out []string
	for _, t := range tools {
		out = append(out, t.Name)
	}
	return out, err
}

// Missing lists the built-in actions that cannot run here, and why. Before the
// runner has started, it cannot know which tools are missing.
func (e *Engine) Missing(ctx context.Context) (map[action.Kind]string, error) {
	installed := func(string) bool { return true }
	if e.Ready() {
		tools, err := e.Tools(ctx)
		if err != nil {
			return nil, err
		}
		installed = func(name string) bool { return slices.Contains(tools, name) }
	}
	host := action.Setup{OS: e.opts.OS, RawSockets: e.opts.OS == "linux", Templates: e.opts.Templates}
	out := map[action.Kind]string{}
	for _, k := range action.Kinds() {
		if why := k.Unavailable(host, installed); why != "" {
			out[k] = why
		}
	}
	return out, nil
}

// Original opens evidence exactly as it was saved, after checking that nobody
// changed it. If it can no longer be trusted, why says so and there is nothing
// to read.
func (e *Engine) Original(ctx context.Context, number int64) (r io.ReadCloser, why string, err error) {
	r, err = evidence.Open(ctx, e.c, number)
	switch {
	case errors.Is(err, evidence.ErrChanged):
		return nil, "its file was changed after it was saved, so it proves nothing any more", nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, "its file is missing", nil
	}
	return r, "", err
}

// Unreadable names the credentials whose value cannot be found right now, so
// that nothing can look for them in a text.
func (e *Engine) Unreadable(ctx context.Context) ([]string, error) {
	values, err := e.credentials(ctx)
	if err != nil {
		return nil, err
	}
	list, err := e.c.Credentials(ctx)
	var out []string
	for _, c := range list {
		if values[c.Name] == "" {
			out = append(out, c.Name)
		}
	}
	return out, err
}
