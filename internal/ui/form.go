package ui

import (
	"context"
	"slices"
	"strings"
	"time"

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
	prev        string // where a hidden page goes back to, if not to the last one that is not hidden

	// a line of text
	get      func() string
	set      func(string) error
	optional bool
	secret   bool // shown as dots
	joined   bool // it is so small that it is drawn below the line of text before it
	path     app.PathKind
	read     func(context.Context, string) (func(), error) // instead of set, for what takes time. The answer keeps it

	// one of several answers. pick may name the page to go to
	choices []option
	chosen  func() string
	pick    func(string) string
	able    func(string) error // refuses an answer

	// one of many answers. With other, the last line, the list has a search. pick
	// gets nothing for that line. facts is what is known about a line, for the box
	// beside the list, and brief the most important of it, for below the list
	other        *option
	facts, brief func(value string, w int) []string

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
	fixed                     string               // why this line of a review cannot be changed
	open                      func(*Model) tea.Cmd // what a line of a review does, instead of showing its page
	also                      string               // searched too, but not shown
	less                      string               // stands on the right if there is no room for all of it
	warn                      string               // stands behind the label, in red
}

// begins is the value of a review's last line, if enter on it finishes the form.
const begins = "begin"

// form asks one question at a time. Every answer is saved, so closing loses
// nothing.
type form struct {
	steps   []string
	pages   func() []page
	at      string
	field   *field
	answers *answers
	find    *finder
	typed   map[string]string // text that was not entered yet
	sel     int
	top     int
	inList  bool      // the arrows went from the field to the list
	since   time.Time // the question is on the screen
	err     string
	note    string // what changed by itself. It stays until it is looked at again
	saved   bool
	unsaved bool                                          // the answers count only at the end
	inWork  bool                                          // it was opened from a workspace
	editing bool                                          // it goes back to the review
	changes bool                                          // it starts at the review, to change something that exists
	save    func(step string) func(context.Context) error // copies the answers, then writes them
	finish  func(*Model) tea.Cmd
	leave   func(*Model) tea.Cmd
	done    func(*Model) tea.Cmd // instead of a review, for the page "done"
	fetch   func(*Model) tea.Cmd // gets a list that a page needs, then shows that page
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

func (p page) text() bool { return p.line() || p.add != nil }

// line reports whether the answer is one line of text.
func (p page) line() bool { return p.set != nil || p.read != nil }

func (p page) finds() bool { return p.other != nil }

func (f *form) typing() bool {
	p := f.page()
	return p.finds() || p.text() && !f.inList
}

// show goes to a page.
func (f *form) show(m *Model, id string) {
	f.at, f.sel, f.top, f.inList, f.err, f.since = id, 0, 0, false, "", m.opts.Now()
	p := f.page()
	switch {
	case p.review != nil:
		// Starting is chosen only if every line above it is on the screen.
		lines := p.review()
		if room := m.h - 11 - len(wrap(p.tip, min(76, m.w-4), m.look.dim)); lines[len(lines)-1].value == begins && len(lines) <= room {
			f.sel = len(lines) - 1
		}
	case p.line():
		f.field = f.fieldOf(m.look, p)
	case p.add != nil:
		f.field = newField(m.look, f.typed[id], p.placeholder)
	case p.finds():
		f.field = newField(m.look, "", p.placeholder)
		f.find = newFinder(p.choices, *p.other, p.chosen(), f.field)
	case p.chosen != nil:
		f.sel = max(0, slices.IndexFunc(p.choices, func(o option) bool { return o.value == p.chosen() }))
		f.answers = newAnswers(p.choices, &f.sel)
	}
}

// fieldOf is the field of a line of text, with what was typed there before.
func (f *form) fieldOf(l look, p page) *field {
	value := p.get()
	if t, ok := f.typed[p.id]; ok {
		value = t
	}
	in := newField(l, value, p.placeholder).forPath(p.path)
	if p.secret {
		in.secret()
	}
	return in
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
	if f.editing && (!p.hidden || p.finds()) {
		f.editing = false
		return f.goOn(m, "review")
	}
	if f.changes && p.review != nil {
		return f.leave(m)
	}
	all, to := f.pages(), p.prev
	for i := f.index(p.id) - 1; i >= 0 && to == ""; i-- {
		if !all[i].hidden {
			to = all[i].id
		}
	}
	if to == "" {
		return f.leave(m)
	}
	return f.store(m, to, func(m *Model) tea.Cmd { f.show(m, to); return nil })
}

func (f *form) paste(m *Model, s string) tea.Cmd {
	p := f.page()
	lines := strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
	if p.add == nil || len(lines) < 2 {
		if f.field.paste(s); p.finds() {
			f.err = ""
			f.find.search()
			return nil
		}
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
		if p.finds() && f.find.clear() {
			f.err = ""
			return nil
		}
		return f.back(m)
	}
	switch {
	case p.finds():
		return f.findKey(m, p, k)
	case p.line():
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
		} else if key == "enter" && lines[f.sel].value == begins {
			if tooEarly(m, f.since) { // it was typed for the question before
				return nil
			}
			return f.finish(m)
		} else if key == "enter" {
			f.editing, f.err = true, ""
			if open := lines[f.sel].open; open != nil {
				return open(m)
			}
			f.show(m, lines[f.sel].value)
		} else if key == "ctrl+s" {
			return f.finish(m)
		}
	default:
		done, err := f.answers.key(k, func(i int) error {
			if p.able == nil {
				return nil
			}
			return p.able(p.choices[i].value)
		})
		if err != nil {
			f.err = sentence(err.Error())
		} else if done {
			return f.goOn(m, p.pick(p.choices[f.sel].value))
		}
	}
	return nil
}

func (f *form) findKey(m *Model, p page, k tea.KeyPressMsg) tea.Cmd {
	f.err = ""
	if k.String() != "enter" {
		return f.find.key(m, k)
	}
	value := f.find.chosen().value
	if value != "" && p.able != nil {
		if err := p.able(value); err != nil {
			f.err = sentence(err.Error())
			return nil
		}
	}
	return f.goOn(m, p.pick(value))
}

func (f *form) textKey(m *Model, p page, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		if p.read != nil {
			return f.readAnswer(m, p, f.field.value())
		}
		if err := p.set(f.field.value()); err != nil {
			f.err = sentence(err.Error())
			return nil
		}
		return f.goOn(m, "")
	}
	f.err = ""
	return m.typed(f.field, k)
}

// readAnswer checks an answer away from the screen. If something else was typed
// by then, nobody wants the result.
func (f *form) readAnswer(m *Model, p page, typed string) tea.Cmd {
	return task(m, func(ctx context.Context) (func(), error) { return p.read(ctx, typed) }, func(m *Model, keep func(), err error) tea.Cmd {
		if m.screen != f || f.at != p.id || f.field.value() != typed {
			return nil
		}
		if err != nil {
			f.err = sentence(err.Error())
			return nil
		}
		keep()
		return f.goOn(m, "")
	})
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
