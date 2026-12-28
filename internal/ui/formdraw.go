package ui

import (
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/app"
)

func (f *form) draw(m *Model, w, h int) []string {
	l, p := m.look, f.page()
	rows := m.head(w, nil, f.stepLine(l, p, w))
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
		body = append(body, f.rows(l, p.review(), bw, room-2, true, nil)...)
		body = append(body, "", paint(bw, nil, span{" ^S ", l.button}, span{" " + p.finish, l.bold}, span{"   " + p.note, l.dim}))
		left = []hint{{"^S", strings.ToLower(p.finish)}, {"enter", "change"}, {"↑↓", "choose"}}
	default:
		body = append(body, f.rows(l, p.choices, bw, room, true, nil)...)
	}
	if len(after) > 0 {
		body = append(append(body, ""), after...)
	}
	if f.saved && f.err == "" && p.review == nil && !p.secret && len(body)+2 < h-4 {
		body = append(body, "", l.good.Render("✓ ")+l.dim.Render("Saved. You can leave and finish later."))
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, right)...)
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

// rows draws a list, with help under each line if there is room for it.
func (f *form) rows(l look, items []option, w, room int, active bool, marked func(int) bool) []string {
	lines, gap := 1, 0
	if slices.ContainsFunc(items, func(o option) bool { return o.help != "" }) {
		lines = 2
	}
	if len(items)*(lines+1) <= room && lines == 2 {
		gap = 1
	}
	if len(items)*lines > room && lines == 2 && len(items) > 4 {
		lines = 1
	}
	show := max(1, room/(lines+gap))
	f.top = window(f.top, f.sel, len(items), show)
	var out []string
	for i := f.top; i < min(len(items), f.top+show); i++ {
		o, on := items[i], active && i == f.sel
		left := []span{{o.label, l.plain}}
		if marked != nil {
			box := span{"[ ] ", l.dim}
			if marked(i) {
				box = span{"[x] ", l.good}
			}
			left = append([]span{box}, left...)
		}
		out = append(out, l.row(w, on, left, []span{{o.right, l.dim}}))
		if lines == 2 && o.help != "" {
			indent := ""
			if marked != nil {
				indent = "    "
			}
			// The second line has the tint, not the mark.
			out = append(out, l.under(w, on, indent+o.help))
		}
		if gap == 1 && i+1 < len(items) {
			out = append(out, "")
		}
	}
	if len(items) > show {
		out = append(out, l.dim.Render(" "+itoa(f.sel+1)+" of "+itoa(len(items))))
	}
	return out
}

func (f *form) stepLine(l look, p page, w int) []span {
	now := slices.Index(f.steps, p.step)
	if w < 100 {
		return []span{{itoa(now+1) + " of " + itoa(len(f.steps)) + " ", l.dim}, {p.step, l.active}}
	}
	var out []span
	for i, s := range f.steps {
		switch {
		case i == now:
			out = append(out, span{" " + itoa(i+1) + " " + s + " ", l.active})
		case i < now || f.editing:
			out = append(out, span{" ✓", l.good}, span{" " + s + " ", l.dim})
		default:
			out = append(out, span{" " + itoa(i+1) + " " + s + " ", l.dim})
		}
	}
	return out
}
