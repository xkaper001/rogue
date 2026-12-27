package burp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/xkaper001/rogue/internal/mcp"
)

// Caller is a connection to Burp.
type Caller interface {
	Call(ctx context.Context, tool string, input json.RawMessage) (mcp.Result, error)
}

var errEditing = errors.New("the settings of Burp did not change. In Burp's MCP tab, turn on “Enable tools that can edit your config”, then connect again")

// look reads one level. What Burp says is never repeated in an error.
func look(ctx context.Context, b Caller, l Level) (Options, error) {
	read, _ := l.Tools()
	r, err := b.Call(ctx, read, json.RawMessage("{}"))
	switch {
	case ctx.Err() != nil:
		return Options{}, ctx.Err()
	case err != nil || r.Failed || r.Cut:
		return Options{}, fmt.Errorf("the %s of Burp could not be read", l)
	}
	return ReadOptions(l, r.Text)
}

// set changes one level, and reads it again. What the tool answers proves
// nothing: it also answers when changes are switched off.
func set(ctx context.Context, b Caller, l Level, text string) (Options, error) {
	_, change := l.Tools()
	in, err := json.Marshal(map[string]string{"json": text})
	if err != nil {
		return Options{}, err
	}
	if _, err := b.Call(ctx, change, in); ctx.Err() != nil {
		return Options{}, ctx.Err()
	} else if err != nil {
		return Options{}, fmt.Errorf("the %s of Burp could not be changed", l)
	}
	return look(ctx, b, l)
}

// Point makes Burp send everything through a proxy, and proves it by reading the
// settings again. What they were before is kept first. unread is true if Burp
// does not show the proxy's password.
func (h *Hold) Point(ctx context.Context, b Caller, w Way) (unread bool, err error) {
	now := map[Level]Options{}
	for _, l := range Levels { // both, before anything is changed
		if now[l], err = look(ctx, b, l); err != nil {
			return false, err
		}
	}
	if err := h.remember(now); err != nil {
		return false, err
	}
	for _, l := range Levels {
		after, err := set(ctx, b, l, now[l].Through(w))
		if err != nil {
			return false, err
		}
		hidden, err := after.Goes(w)
		if err != nil {
			if after.Same(now[l]) {
				err = errEditing
			}
			return false, err
		}
		unread = unread || hidden
	}
	return unread, nil
}

// remember keeps the settings that are not Rogue's own. A level that points at
// Rogue already was kept when that began.
func (h *Hold) remember(now map[Level]Options) error {
	old, err := h.Old()
	if err != nil {
		return err
	}
	secret, changed := map[Level]bool{}, false
	for _, l := range Levels {
		if o, ok := old[l]; ok && now[l].Ours() {
			r, err := ReadOptions(l, o.Text)
			secret[l] = err != nil || r.HasPassword()
			continue
		} else if now[l].Ours() {
			continue // nobody knows any more what was there
		}
		var o Old
		o.Text, o.Lost = now[l].Back()
		r, err := ReadOptions(l, o.Text) // without what Burp did not show
		old[l], secret[l], changed = o, err != nil || r.HasPassword(), true
	}
	if !changed {
		return nil
	}
	return h.keep(old, secret)
}

// Restored says how giving the old settings back went.
type Restored struct {
	Kept []Level // these were changed by someone since, so Rogue left them
	Lost bool    // a password must be typed again, because Burp had not shown it
}

// Restore gives Burp the settings it had before. From then on it reaches targets
// directly.
func (h *Hold) Restore(ctx context.Context, b Caller) (r Restored, err error) {
	old, err := h.Old()
	if err != nil {
		return r, err
	}
	for _, l := range Levels {
		o, ok := old[l]
		if !ok {
			continue
		}
		now, err := look(ctx, b, l)
		if err != nil {
			return r, err
		}
		if !now.Ours() {
			r.Kept = append(r.Kept, l)
			continue
		}
		want, err := ReadOptions(l, o.Text)
		if err != nil {
			return r, err
		}
		after, err := set(ctx, b, l, o.Text)
		if err != nil {
			return r, err
		}
		if !after.Same(want) {
			if after.Same(now) {
				return r, errEditing
			}
			return r, fmt.Errorf("the %s of Burp are not what they were before. Look at them in Burp, under Network, Connections", l)
		}
		r.Lost = r.Lost || o.Lost
	}
	return r, h.Forget()
}

// Denied reports whether an answer means that Burp did not send a request,
// because the operator said no in Burp.
func Denied(text string) bool {
	return strings.TrimSpace(text) == "Send HTTP request denied by Burp Suite"
}
