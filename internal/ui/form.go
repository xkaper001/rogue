package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// page is one question. Which of the functions are set says what kind it is.
type page struct {
	id, step    string // step is its label along the top
	title, help string
	tip         string
	placeholder string
	hidden      bool   // reached only from another page
	next        string // where a hidden page goes on

	// a line of text
	get      func() string
	set      func(string) error
	optional bool
	secret   bool // shown as dots
	path     app.PathKind

	// one of several answers. pick may name the page to go to
	choices []option
	chosen  func() string
	pick    func(string) string
	able    func(string) error // refuses an answer

	// a list, one item at a time. add may name the page to go to
	items  func() []option
	add    func(string) (string, error)
	remove func(int)

	// several of a list
	marked func(int) bool
	toggle func(int)
	enough func() error

	// something to do elsewhere, before going on. change is the page that e opens
	tasks  []option
	change string

	// the last page
	review func() []option // value is the page to change
	finish string
	note   string
}

type option struct {
	value, label, help, right string
	fixed                     string // why this line of a review cannot be changed
}

// form asks one question at a time. Every answer is saved, so closing loses
// nothing.
type form struct {
	steps   []string
	pages   func() []page
	at      string
	field   *field
	typed   map[string]string // text that was not entered yet
	sel     int
	top     int
	inList  bool // the arrows went from the field to the list
	err     string
	saved   bool
	unsaved bool                                          // the answers count only at the end
	inWork  bool                                          // it was opened from a workspace
	editing bool                                          // it goes back to the review
	changes bool                                          // it starts at the review, to change something that exists
	save    func(step string) func(context.Context) error // copies the answers, then writes them
	finish  func(*Model) tea.Cmd
	leave   func(*Model) tea.Cmd
	done    func(*Model) tea.Cmd // instead of a review, for the page "done"
}

func (f *form) page() page {
	all := f.pages()
	if i := f.index(f.at); i >= 0 {
		return all[i]
	}
	f.at = all[0].id
	return all[0]
}

func (f *form) index(id string) int {
	return slices.IndexFunc(f.pages(), func(p page) bool { return p.id == id })
}

func (p page) text() bool { return p.set != nil || p.add != nil }

func (f *form) typing() bool { return f.page().text() && !f.inList }

// show goes to a page.
func (f *form) show(m *Model, id string) {
	f.at, f.sel, f.top, f.inList, f.err = id, 0, 0, false, ""
	p := f.page()
	switch {
	case p.set != nil:
		value := p.get()
		if t, ok := f.typed[id]; ok {
			value = t
		}
		f.field = newField(m.look, value, p.placeholder).forPath(p.path)
		if p.secret {
			f.field.secret()
		}
	case p.add != nil:
		f.field = newField(m.look, f.typed[id], p.placeholder)
	case p.chosen != nil:
		f.sel = max(0, slices.IndexFunc(p.choices, func(o option) bool { return o.value == p.chosen() }))
	}
}

// keep remembers half-typed text.
func (f *form) keep() {
	if f.page().text() {
		f.typed[f.at] = f.field.value()
	}
}

// goOn saves the draft and shows the next question.
func (f *form) goOn(m *Model, to string) tea.Cmd {
	p := f.page()
	delete(f.typed, p.id)
	if to == "" {
		if to = p.next; to == "" {
			all := f.pages()
			for _, n := range all[f.index(p.id)+1:] {
				if !n.hidden {
					to = n.id
					break
				}
			}
		}
		if i := f.index(p.next); f.editing && (i < 0 || !f.pages()[i].hidden) { // a hidden page belongs to this question
			to = "review"
		}
	}
	if to == "review" {
		f.editing = false
	}
	from := f.at
	if to == "done" {
		return f.store(m, from, f.done)
	}
	return f.store(m, to, func(m *Model) tea.Cmd {
		if f.at == from {
			f.show(m, to)
		}
		return nil
	})
}

func (f *form) store(m *Model, step string, next func(*Model) tea.Cmd) tea.Cmd {
	write := f.save(step)
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, write(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if err != nil {
			f.err = "This could not be saved: " + err.Error()
			return nil
		}
		f.saved = !f.unsaved
		return next(m)
	})
}

func (f *form) back(m *Model) tea.Cmd {
	f.keep()
	p := f.page()
	if f.editing && !p.hidden {
		f.editing = false
		return f.goOn(m, "review")
	}
	if f.changes && p.review != nil {
		return f.leave(m)
	}
	all := f.pages()
	for i := f.index(p.id) - 1; i >= 0; i-- {
		if !all[i].hidden {
			to := all[i].id
			return f.store(m, to, func(m *Model) tea.Cmd { f.show(m, to); return nil })
		}
	}
	return f.leave(m)
}

func (f *form) paste(m *Model, s string) tea.Cmd {
	p := f.page()
	lines := strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
	if p.add == nil || len(lines) < 2 {
		f.field.paste(s)
		return m.suggest(f.field)
	}
	added, bad := 0, ""
	for _, line := range lines {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if _, err := p.add(line); err != nil {
			if bad == "" {
				f.field.set(line)
				bad = " Not added: " + line + ", because " + err.Error()
			}
			continue
		}
		added++
	}
	f.err = ""
	if bad != "" {
		f.err = plural(added, "line", "lines") + " added." + bad
	}
	return f.store(m, f.at, func(*Model) tea.Cmd { return nil })
}

func (f *form) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	p, key := f.page(), k.String()
	if key == "esc" {
		if f.inList {
			f.inList = false
			return nil
		}
		return f.back(m)
	}
	switch {
	case p.set != nil:
		return f.textKey(m, p, k)
	case p.add != nil:
		return f.listKey(m, p, k)
	case p.toggle != nil:
		items := p.items()
		if at, ok := move(k, f.sel, len(items)); ok {
			f.sel = at
		} else if key == "space" && len(items) > 0 {
			f.err = ""
			p.toggle(f.sel)
		} else if key == "enter" {
			if err := p.enough(); err != nil {
				f.err = sentence(err.Error())
				return nil
			}
			return f.goOn(m, "")
		}
	case p.tasks != nil:
		if key == "enter" {
			return f.goOn(m, "")
		} else if key == "e" && p.change != "" {
			f.show(m, p.change)
		}
	case p.review != nil:
		lines := p.review()
		if at, ok := move(k, f.sel, len(lines)); ok {
			f.sel = at
		} else if why := lines[f.sel].fixed; key == "enter" && why != "" {
			f.err = why
		} else if key == "enter" {
			f.editing, f.err = true, ""
			f.show(m, lines[f.sel].value)
		} else if key == "ctrl+s" {
			return f.finish(m)
		}
	default:
		if at, ok := move(k, f.sel, len(p.choices)); ok {
			f.sel = at
		} else if key == "enter" {
			if p.able != nil {
				if err := p.able(p.choices[f.sel].value); err != nil {
					f.err = sentence(err.Error())
					return nil
				}
			}
			return f.goOn(m, p.pick(p.choices[f.sel].value))
		}
	}
	return nil
}

func (f *form) textKey(m *Model, p page, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		if err := p.set(f.field.value()); err != nil {
			f.err = sentence(err.Error())
			return nil
		}
		return f.goOn(m, "")
	}
	f.err = ""
	return m.typed(f.field, k)
}

func (f *form) listKey(m *Model, p page, k tea.KeyPressMsg) tea.Cmd {
	items := p.items()
	if f.inList {
		switch k.String() {
		case "enter": // back into the field, to change it
			f.field.set(items[f.sel].value)
			fallthrough
		case "d", "backspace", "delete":
			p.remove(f.sel)
			if k.String() == "enter" || len(items) == 1 {
				f.inList = false
			}
			f.sel = max(0, min(f.sel, len(items)-2))
			return f.store(m, f.at, func(*Model) tea.Cmd { return nil })
		case "down", "j":
			if f.sel == len(items)-1 {
				f.inList = false
				return nil
			}
		}
		f.sel, _ = move(k, f.sel, len(items))
		return nil
	}
	switch k.String() {
	case "up":
		if len(items) > 0 {
			f.inList, f.sel = true, len(items)-1
		}
	case "tab": // only enter moves on
	case "enter":
		v := f.field.value()
		if v == "" {
			return f.goOn(m, "") // nothing more to add
		}
		to, err := p.add(v)
		if err != nil {
			f.err = sentence(err.Error())
			return nil
		}
		f.err = ""
		f.field.set("")
		if to != "" {
			return f.goOn(m, to)
		}
		return f.store(m, f.at, func(*Model) tea.Cmd { return nil })
	default:
		f.err = ""
		f.field.key(k)
	}
	return nil
}

func (f *form) draw(m *Model, w, h int) []string {
	l, p := m.look, f.page()
	rows := m.head(w, nil, f.stepLine(l, p, w))
	bw := min(76, w-4)
	body := append(wrap(p.title, bw, l.bold), wrap(p.help, bw, l.dim)...)
	body = append(body, "")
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
	room := h - 4 - len(body) - len(after) - 2
	switch {
	case p.set != nil:
		body = append(body, f.field.box(l, bw, true)...)
		body = append(body, f.field.names(l, bw, room-3)...)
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
