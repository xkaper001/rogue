package ui

import (
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/app"
)

func (f *form) draw(m *Model, w, h int) []string {
	l, p := m.look, f.page()
	if p.finds() {
		return f.drawFinder(m, p, w, h)
	}
	rows := m.stepHead(f, p, w)
	bw := min(76, w-4)
	both := f.together(p)
	var body []string
	if both == nil {
		body = append(asked(l, p, bw), "")
	}
	left := []hint{{"enter", "save and continue"}, {"↑↓", "choose"}}
	right := []hint{{"?", "explain"}, {"esc", "back"}}
	if f.typing() {
		right = right[1:]
	}
	var after []string
	if f.err != "" {
		after = wrap(f.err, bw, l.danger)
	} else if p.review != nil && f.note != "" {
		after = wrap(f.note, bw, l.attention)
	} else if p.tip != "" {
		after = wrap(p.tip, bw, l.dim)
	}
	if both != nil {
		body, after = f.drawBoth(l, both, after, bw), nil
	}
	room := h - 4 - len(body) - len(after) - 2
	switch {
	case p.line():
		if both == nil {
			body = append(body, f.field.box(l, bw, true)...)
			body = append(body, f.field.names(l, bw, room-3)...)
		}
		left = []hint{{"enter", "save and continue"}}
		if p.path != app.NoPath {
			left = append(left, hint{"tab", "complete"})
		}
		if p.optional && f.field.value() == "" {
			left[0].does = "skip"
		} else if p.optional {
			left = append(left, hint{"^U", "clear"})
		}
	case p.add != nil:
		items := p.items()
		if len(items) > 0 {
			body = append(body, f.rows(l, items, bw, room-4, f.inList, nil)...)
			body = append(body, "")
		}
		body = append(body, f.field.box(l, bw, !f.inList)...)
		left = []hint{{"enter", "add"}}
		if f.field.value() == "" {
			left[0].does = "continue"
		}
		if len(items) > 0 {
			left = append(left, hint{"↑", "edit or remove"})
		}
		if f.inList {
			left = []hint{{"enter", "edit"}, {"d", "remove"}, {"↑↓", "choose"}, {"esc", "add another"}}
			right = nil
		}
	case p.toggle != nil:
		body = append(body, f.rows(l, p.items(), bw, room, true, p.marked)...)
		left = []hint{{"space", "on or off"}, {"enter", "save and continue"}, {"↑↓", "choose"}}
	case p.tasks != nil:
		body = append(body, taskRows(l, p.tasks, bw, room)...)
		left = []hint{{"enter", "done, check it"}}
		if p.change != "" {
			left = append(left, hint{"e", "change the address"})
		}
	case p.review != nil:
		lines := p.review()
		body = append(body, f.rows(l, lines, bw, room-2, true, nil)...)
		if lines[len(lines)-1].value == begins {
			body = append(body, "", l.dim.Render(" "+p.note))
			left = []hint{{"enter", "change"}, {"↑↓", "choose"}}
			if lines[f.sel].value == begins {
				left[0].does = strings.ToLower(p.finish)
			}
			break
		}
		body = append(body, "", paint(bw, nil, span{" ^S ", l.stamped}, span{" " + p.finish, l.bold}, span{"   " + p.note, l.dim}))
		left = []hint{{"^S", strings.ToLower(p.finish)}, {"enter", "change"}, {"↑↓", "choose"}}
	default:
		body = append(body, f.answers.draw(l, p.choices, bw, room)...)
	}
	if len(after) > 0 {
		body = append(append(body, ""), after...)
	}
	if f.saved && f.err == "" && p.review == nil && !p.secret && len(body)+2 < h-4 {
		body = append(body, "", savedLine(l))
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, right)...)
}

func savedLine(l look) string {
	return l.good.Render("✓ ") + l.dim.Render("Saved. You can leave and finish later.")
}

func asked(l look, p page, w int) []string {
	return append(wrap(p.title, w, l.bold), wrap(p.help, w, l.dim)...)
}

// together returns the two small questions that share the screen, or nothing.
func (f *form) together(p page) []page {
	all, i := f.pages(), f.index(p.id)
	switch {
	case p.joined && i > 0:
		return all[i-1 : i+1]
	case i+1 < len(all) && all[i+1].joined:
		return all[i : i+2]
	}
	return nil
}

// drawBoth draws two questions. Each is still answered and saved by itself, so
// what is said about an answer stands below its own field.
func (f *form) drawBoth(l look, both []page, after []string, w int) (out []string) {
	for i, p := range both {
		if i > 0 {
			out = append(out, "")
		}
		out = append(out, asked(l, p, w)...)
		if p.id != f.at {
			out = append(out, f.fieldOf(l, p).box(l, w, false)...)
			continue
		}
		out = append(append(out, f.field.box(l, w, true)...), after...)
	}
	return out
}

// taskRows numbers what the operator has to do in another program.
func taskRows(l look, tasks []option, w, room int) (out []string) {
	for i, t := range tasks {
		out = append(out, paint(w, nil, span{itoa(i+1) + "  ", l.key}, span{t.label, l.plain}), paint(w, nil, span{"   " + t.help, l.dim}))
		if room >= 3*len(tasks) && i+1 < len(tasks) {
			out = append(out, "")
		}
	}
	return out
}

// stepHead is the header of a page, with the steps as tabs where they fit.
func (m *Model) stepHead(f *form, p page, w int) []string {
	now := slices.Index(f.steps, p.step)
	if w < 100 || m.prefs.Compact {
		return m.head(w, nil, []span{{itoa(now+1) + " of " + itoa(len(f.steps)) + "  ", m.look.dim}, {caps(p.step), m.look.mark}})
	}
	var steps []tab
	for i, s := range f.steps {
		name := itoa(i+1) + " " + s
		if i != now && (i < now || f.editing) {
			name = "✓ " + s
		}
		steps = append(steps, tab{name, i == now})
	}
	return m.head(w, nil, nil, steps...)
}
