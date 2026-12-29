package ui

import (
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// runFrame is how the rows inside the run dialog are shared out. It comes from
// the window and from what the dialog is for, never from what it shows, so that
// the box holds still.
type runFrame struct {
	gap  int // empty rows below the title
	list int // the actions and the help for the chosen one, or the field
	body int // the command and what it reaches
}

// frame uses all of a small window, and leaves more around it in a larger one.
func (r *runMenu) frame(h int) runFrame {
	rows := max(16, min(h-4, 12+h/3, 26))
	var f runFrame
	if rows >= 20 {
		f.gap = 1
	}
	rest := rows - 1 - f.gap - 2 // the title, the last rule and the keys
	if r.call == 0 {
		f.list = max(3, min(len(r.actions)+1, (rows-6)/3))
		rest -= f.list + 1
	}
	f.body = rest
	return f
}

// rows is everything inside the box.
func (f runFrame) rows() int {
	n := 1 + f.gap + f.body + 2
	if f.list > 0 {
		n += f.list + 1
	}
	return n
}

// wheel moves the choice over the list, and what is below it anywhere else.
func (r *runMenu) wheel(m *Model, y int, up bool) tea.Cmd {
	f := r.frame(m.h)
	y -= middle(m.w, m.h, r.width(), f.rows()+2).Y + 1 + 1 + f.gap // the border and the title
	if r.own == nil && y >= 0 && y < f.list {
		k := tea.KeyPressMsg{Code: tea.KeyDown}
		if up {
			k.Code = tea.KeyUp
		}
		return r.key(m, k)
	}
	if up {
		r.scroll = max(0, r.scroll-1)
	} else {
		r.scroll++ // drawing knows where the end is
	}
	return nil
}

// drawTop draws the title and below it the actions, or the field in their place.
func (r *runMenu) drawTop(l look, w int, f runFrame) []string {
	about := r.about
	chosen := r.actions[r.at]
	if r.own != nil {
		chosen = r.actions[r.back]
	}
	if r.own != nil && f.list < 4 && len(r.actions) > 1 {
		about = chosen.Title // there is no row for it
	}
	out := block([]string{ends(w, nil, []span{{r.title, l.bold}}, []span{{about, l.dim}})}, w, 1+f.gap)
	switch {
	case f.list == 0:
		return out
	case r.own == nil:
		return append(append(out, r.drawList(l, w, f.list)...), l.rule(w))
	}
	var above []string
	if f.list > 3 && len(r.actions) > 1 {
		above = []string{l.row(w, true, []span{{chosen.Title, l.plain}}, []span{{chosen.Risk, l.dim}})}
	}
	field := append(block(above, w, f.list-3), r.own.box(l, w, true)...)
	return append(append(out, field...), l.rule(w))
}

// drawList draws the actions. The help for the chosen one has its own place
// below them, so that it moves nothing.
func (r *runMenu) drawList(l look, w, h int) []string {
	room := h - 1
	r.top = window(r.top, r.at, len(r.actions), room)
	var out []string
	for i := r.top; i < min(len(r.actions), r.top+room); i++ {
		a, st := r.actions[i], l.plain
		if a.Unavailable != "" {
			st = l.dim
		}
		out = append(out, l.row(w, i == r.at, []span{{a.Title, st}}, []span{{a.Risk, l.dim}}))
	}
	var of []span
	if len(r.actions) > room {
		of = []span{{itoa(r.at+1) + " of " + itoa(len(r.actions)) + " ", l.dim}}
	}
	help := ends(w, nil, []span{{"   " + r.actions[r.at].Help, l.dim}}, of)
	return append(block(out, w, room), help)
}

// drawBody draws what is known about the chosen action. While a check runs it
// says nothing about the action before.
func (r *runMenu) drawBody(m *Model, w, h int) []string {
	l, a := m.look, r.actions[r.at]
	switch {
	case a.Unavailable != "":
		return wrap("Not available: "+a.Unavailable+".", w, l.attention)
	case r.err != "":
		return wrap(r.err, w, l.danger)
	case r.check != nil:
		return r.drawCheck(m, *r.check, w, h)
	case r.slow:
		return []string{l.dim.Render("Checking…")}
	case !r.checking && a.Kind == app.OwnCommand:
		return wrap("Rogue shows what your command reaches before anything runs.", w, l.dim)
	}
	return nil
}

// keys are the ones that work now.
func (r *runMenu) keys() []hint {
	c, a := r.check, r.actions[r.at]
	var left []hint
	switch {
	case a.Unavailable != "":
		return []hint{{"↑↓", "choose"}}
	case r.call != 0:
		left = []hint{{"enter", "run"}}
	case r.own != nil && c == nil:
		left = []hint{{"enter", "check"}}
	case r.own != nil:
		left = []hint{{"enter", "run"}}
	case a.Kind == app.OwnCommand:
		return []hint{{"enter", "write it"}, {"↑↓", "choose"}}
	default:
		left = []hint{{"enter", "run"}, {"e", "edit command"}, {"o", "options"}, {"↑↓", "choose"}}
	}
	if r.slow {
		return without(left, "enter", "e")
	}
	if c == nil {
		return left
	}
	scopeKey := "s"
	if r.own != nil {
		scopeKey = "^O"
	}
	switch {
	case c.Answer == app.Refused:
		left = append(left, hint{scopeKey, "open scope"})
		if c.Instead != nil {
			left[0].does = "show this instead"
		} else if !r.more {
			left = left[1:]
		}
	case c.Answer == app.TypeHost && len(c.Names) == 1:
		left = append(left, hint{scopeKey, "add to scope"})
	}
	if r.more {
		left = append([]hint{{"enter", "read on"}}, left[1:]...)
	}
	return left
}

func without(hints []hint, keys ...string) []hint {
	return slices.DeleteFunc(hints, func(h hint) bool { return slices.Contains(keys, h.key) })
}
