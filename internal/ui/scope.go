package ui

import (
	"context"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// scopeEditor shows what may be tested, and changes it. Every change saves a
// new version.
type scopeEditor struct {
	history bool
	chosen  string // kept by name, so that new data never moves it
	top     int
	add     *field
	err     string
}

// tabs are the views of a screen, under its header, with a line under each name.
func (l look) tabs(w int, title string, names []string, at int, right string) []string {
	first := 0
	for size := func() (n int) {
		for _, s := range names[first : at+1] {
			n += cellWidth(s) + 3
		}
		return n
	}; first < at && size()+cellWidth(title)+cellWidth(right)+6 > w-4; first++ {
	}
	var shown []tab
	for i := first; i < len(names); i++ {
		shown = append(shown, tab{names[i], i == at})
	}
	left := []span{{caps(title), l.plain}}
	if title != "" {
		left[0].text += "   "
	}
	if first > 0 {
		left = append(left, span{"‹ ", l.dim})
	}
	line, under := l.tabRow(shown)
	room := w - 4
	if right != "" {
		room -= cellWidth(right) + 1
	}
	under = append([]span{{spaces(width(left)), l.line}}, under...)
	return []string{"  " + ends(w-4, nil, append(left, line...), []span{{right, l.dim}}) + "  ", "  " + clip(max(0, room), under) + spaces(w-2-max(0, room))}
}

// split puts a list beside its details, or only one of them in a small window.
func (l look) split(w, h, rightW int, onlyRight bool, left, right func(w, h int) []string) []string {
	return l.splitBy(l.line.Render("│"), w, h, rightW, onlyRight, left, right)
}

// splitBy is split with a line of its own look between the two.
func (l look) splitBy(line string, w, h, rightW int, onlyRight bool, left, right func(w, h int) []string) []string {
	if w < twoPanes {
		if onlyRight {
			return inset(block(right(w-4, h), w-4, h), 2)
		}
		return inset(block(left(w-2, h), w-2, h), 1)
	}
	a := inset(block(left(w-rightW-3, h), w-rightW-3, h), 1)
	b := inset(block(right(rightW-4, h), rightW-4, h), 2)
	out := make([]string, h)
	for i := range out {
		out[i] = a[i] + line + b[i]
	}
	return out
}

func (s *scopeEditor) typing() bool { return s.add != nil }

type scopeLine struct {
	id      string
	entry   *app.ScopeEntry
	pending *app.Pending
}

func (s *scopeEditor) lines(m *Model) (out []scopeLine) {
	sc := &m.work.snap.Scope
	for i := range sc.Entries {
		e := &sc.Entries[i]
		id := e.Value
		if e.Excluded {
			id = "!" + id
		}
		out = append(out, scopeLine{id: id, entry: e})
	}
	for i := range sc.Pending {
		p := &sc.Pending[i]
		out = append(out, scopeLine{id: "? " + p.Name + p.Address, pending: p})
	}
	return out
}

func (s *scopeEditor) at(lines []scopeLine) int {
	for i, x := range lines {
		if x.id == s.chosen {
			return i
		}
	}
	return 0
}

func stoppedText(what string, stopped int) string {
	if stopped > 0 {
		what += " " + plural(stopped, "action was", "actions were") + " stopped, because the scope got smaller."
	}
	return what
}

// edit changes the scope and says what that stopped.
func (s *scopeEditor) edit(m *Model, said string, f func(context.Context) (int, error)) tea.Cmd {
	stopped := 0
	return m.change(func(ctx context.Context) (err error) { stopped, err = f(ctx); return err }, func(m *Model) tea.Cmd {
		return m.say(stoppedText(said, stopped))
	})
}

func (s *scopeEditor) paste(_ *Model, text string) tea.Cmd { s.add.paste(text); return nil }

func (s *scopeEditor) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	ws := m.work.ws
	if s.add != nil {
		switch k.String() {
		case "esc":
			s.add, s.err = nil, ""
		case "enter":
			return s.addEntry(m)
		default:
			s.err = ""
			s.add.key(k)
		}
		return nil
	}
	switch k.String() {
	case "esc":
		m.screen = m.work
		return nil
	case "tab", "shift+tab":
		s.history, s.top = !s.history, 0
		return nil
	}
	if s.history {
		s.top = max(0, scrollBy(k, s.top))
		return nil
	}
	lines := s.lines(m)
	if at, ok := move(k, s.at(lines), len(lines)); ok && len(lines) > 0 {
		s.chosen = lines[at].id
		return nil
	}
	if k.String() == "n" {
		s.add = newField(m.look, "", "example.test, *.example.test, 10.0.0.0/24")
		return nil
	}
	if len(lines) == 0 {
		return nil
	}
	x := lines[s.at(lines)]
	if x.pending != nil {
		return s.settle(m, *x.pending, k.String())
	}
	e := *x.entry
	switch k.String() {
	case "d":
		help := "Actions that need it stop straight away."
		if e.Excluded {
			help = "Rogue will no longer refuse commands that touch it."
		}
		return m.ask(question{title: "Remove " + e.Value + " from the scope?", help: help, yes: "Remove", no: "Keep", then: func(m *Model) tea.Cmd {
			return s.edit(m, e.Value+" is removed.", func(ctx context.Context) (int, error) { return ws.RemoveFromScope(ctx, e) })
		}})
	case "enter":
		if e.Name && !e.Excluded && !strings.HasPrefix(e.Value, "*") && !strings.Contains(e.Value, "/") {
			return s.askCovers(m, e.Value)
		}
	case "c":
		if e.Name && !e.Excluded && !strings.HasPrefix(e.Value, "*") && !strings.Contains(e.Value, "/") {
			return s.confirmAddresses(m, e.Value)
		}
	}
	return nil
}

func scrollBy(k tea.KeyPressMsg, top int) int {
	switch k.String() {
	case "up", "k":
		return top - 1
	case "down", "j":
		return top + 1
	case "pgup":
		return top - 10
	case "pgdown":
		return top + 10
	case "home":
		return 0
	case "end":
		return 1 << 30
	}
	return top
}

func (s *scopeEditor) settle(m *Model, p app.Pending, key string) tea.Cmd {
	ws := m.work.ws
	switch key {
	case "y":
		allow := func(m *Model) tea.Cmd {
			return s.edit(m, p.Address+" is allowed.", func(ctx context.Context) (int, error) { return ws.Settle(ctx, p, true) })
		}
		if !p.Machine {
			return allow(m)
		}
		return m.ask(question{title: "Allow the whole machine at " + p.Address + "?", help: "A name cannot allow this address on its own, so the address is added to your scope. Every port of it may then be tested.",
			yes: "Allow it", no: "No", then: allow})
	case "x":
		return s.edit(m, p.Address+" is excluded.", func(ctx context.Context) (int, error) { return ws.Settle(ctx, p, false) })
	case "l":
		return m.say("It stays here until you decide. Nothing will contact it.")
	}
	return nil
}

func (s *scopeEditor) addEntry(m *Model) tea.Cmd {
	text, w := s.add.value(), m.work
	type added struct {
		value   string
		stopped int
	}
	return task(m, func(ctx context.Context) (added, error) {
		v, n, err := w.ws.AddToScope(ctx, text)
		return added{v, n}, err
	}, func(m *Model, a added, err error) tea.Cmd {
		if err != nil {
			s.err = sentence(err.Error())
			return nil
		}
		s.add, s.err = nil, ""
		cmds := []tea.Cmd{w.reload(m)}
		if strings.HasPrefix(text, "!") {
			s.chosen = "!" + a.value
			said := a.value + " is excluded. If that machine has other addresses, add them too."
			if strings.HasPrefix(a.value, "*") {
				said = a.value + " is excluded. Rogue can only block the names it has seen."
			}
			return tea.Batch(append(cmds, m.say(stoppedText(said, a.stopped)))...)
		}
		s.chosen = a.value
		if e, err := app.ParseRule(a.value, false); err == nil && app.SingleName(e) {
			cmds = append(cmds, s.askCovers(m, a.value))
		} else {
			cmds = append(cmds, m.say(a.value+" is added."))
		}
		return tea.Batch(cmds...)
	})
}

func (s *scopeEditor) askCovers(m *Model, name string) tea.Cmd {
	set := func(whole bool, said string) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd {
			ws := m.work.ws
			return s.edit(m, said, func(ctx context.Context) (int, error) { return ws.SetCovers(ctx, name, whole) })
		}
	}
	m.push(&menu{title: "What may you test at " + name + "?", help: "Other companies’ websites may share the same server.", since: m.opts.Now(), items: []menuItem{
		{"Only the website", "Rogue won’t scan the rest of the server", set(false, "Only the website may be tested.")},
		{"The whole server", "Choose this only if your permission covers it", set(true, "The whole server may be tested.")},
	}})
	return nil
}

func (s *scopeEditor) confirmAddresses(m *Model, name string) tea.Cmd {
	ws := m.work.ws
	type found struct {
		addrs []string
		alias string
	}
	return task(m, func(ctx context.Context) (found, error) {
		a, alias, err := ws.LookUp(ctx, name)
		return found{a, alias}, err
	}, func(m *Model, f found, err error) tea.Cmd {
		if err != nil || len(f.addrs) == 0 {
			return m.tell(name+" could not be looked up now. Rogue asks before the first run instead.", true)
		}
		help := "Rogue keeps to these addresses, and asks if the name leads somewhere new."
		if f.alias != "" {
			help = name + " is another name for " + f.alias + ", which may belong to another company. " + help
		}
		return m.ask(question{title: name + " is at " + strings.Join(f.addrs, ", ") + ". Is that right?", help: help, yes: "Yes", no: "No", then: func(m *Model) tea.Cmd {
			return s.edit(m, "The addresses of "+name+" are confirmed.", func(ctx context.Context) (int, error) { return ws.ConfirmAddresses(ctx, name, f.addrs) })
		}})
	})
}

func (s *scopeEditor) draw(m *Model, w, h int) []string {
	l, sc := m.look, m.work.snap.Scope
	at := 0
	if s.history {
		at = 1
	}
	right := "Version " + itoa(int(sc.Version))
	if w >= twoPanes {
		right += "   " + sc.When
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Scope", []string{"Current", "History"}, at, right)...)
	body := h - len(rows) - 2
	keys := []hint{{"↑↓", "choose"}, {"n", "add"}}
	if s.history {
		rows = append(rows, inset(block(s.drawHistory(m, w-4, body), w-4, body), 2)...)
		keys = []hint{{"↑↓", "scroll"}, {"tab", "current"}}
		return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"esc", "back"}})...)
	}
	lines := s.lines(m)
	if len(lines) > 0 {
		switch x := lines[s.at(lines)]; {
		case x.pending != nil:
			keys = append(keys, hint{"y", "allow"}, hint{"x", "exclude"}, hint{"l", "later"})
		default:
			if e := x.entry; e.Name && !e.Excluded && !strings.HasPrefix(e.Value, "*") {
				keys = append(keys, hint{"enter", "edit"}, hint{"c", "addresses"})
			}
			keys = append(keys, hint{"d", "remove"})
		}
	}
	keys = append(keys, hint{"tab", "history"})
	if s.add != nil {
		keys = []hint{{"enter", "add"}, {"esc", "cancel"}}
	}
	if w < twoPanes { // the details go under the list
		half := body
		if len(lines) > 0 && s.add == nil {
			half = body - 5
			if lines[s.at(lines)].pending != nil {
				half = body - 10
			}
		}
		rows = append(rows, inset(block(s.drawList(m, lines, w-2, half), w-2, half), 1)...)
		if half < body {
			rows = append(rows, l.rule(w))
			rows = append(rows, inset(block(s.drawDetails(m, lines, w-4), w-4, body-half-1), 2)...)
		}
	} else {
		rows = append(rows, l.split(w, body, max(38, w*3/10), false, func(w, h int) []string { return s.drawList(m, lines, w, h) },
			func(w, _ int) []string { return append([]string{""}, s.drawDetails(m, lines, w)...) })...)
	}
	return append(rows, l.footer(w, keys, []hint{{"?", "explain"}, {"esc", "back"}})...)
}

func (s *scopeEditor) drawList(m *Model, lines []scopeLine, w, h int) []string {
	l, now := m.look, m.opts.Now()
	cols := []column{{0}, {16}, {22}, {12}}
	titles := []string{"Target", "Rule", "Covers", "Added"}
	if w < 70 {
		cols, titles = cols[:3], titles[:3]
		cols[1].width, cols[2].width = 15, 16
	}
	out := []string{"", l.tableHead(w, cols, titles)}
	add := []string{"", l.help(" Every change saves a new version. Press n to add.", w)[0]}
	if s.add != nil {
		add = append([]string{"", l.dim.Render(" Add a target, or start with ! to exclude")}, s.add.box(l, w, true)...)
		if s.err != "" {
			add = append(add, wrap(s.err, w, l.danger)...)
		}
	}
	room := max(1, h-len(out)-len(add))
	at := s.at(lines)
	s.top = window(s.top, at, len(lines), room)
	for i := s.top; i < min(len(lines), s.top+room); i++ {
		var c []span
		if e := lines[i].entry; e != nil {
			rule := span{"● allowed", l.good}
			if e.Excluded {
				rule = span{"× excluded", l.attention}
			}
			c = []span{{e.Value, l.plain}, rule, {e.Covers, l.dim}, {moment(e.Added, now), l.dim}}
		} else {
			p := lines[i].pending
			c = []span{{p.Address, l.plain}, {"◌ needs review", l.attention}, {"from DNS", l.dim}, {moment(p.SeenAt, now), l.dim}}
		}
		out = append(out, l.row(w, i == at, cells(w-5, cols, c[:len(cols)]...), nil))
	}
	if len(lines) == 0 {
		out = append(out, l.dim.Render("   Nothing may be tested yet."))
	}
	return append(out, add...)
}

func (s *scopeEditor) drawDetails(m *Model, lines []scopeLine, w int) []string {
	l := m.look
	if len(lines) == 0 {
		return nil
	}
	x := lines[s.at(lines)]
	if p := x.pending; p != nil {
		out := []string{paint(w, nil, span{p.Address, l.bold}), l.dim.Render("waiting for your decision"), "", l.fact(w, "Found in", span{p.Evidence, l.plain}), l.fact(w, "Linked to", span{p.Name, l.plain}), ""}
		text := "Allowing it covers the website at this address, as far as " + p.Name + " is allowed."
		if p.Machine {
			text = "Allowing it adds the address itself, so the whole machine may be tested. Check that the client owns it first."
		}
		out = append(out, wrap(text, w, l.plain)...)
		out = append(append(out, ""), wrap("Is this included in your permission?", w, l.bold)...)
		return append(out, l.hints(w, []hint{{"y", "allow"}, {"x", "exclude"}, {"l", "later"}}, nil))
	}
	e := x.entry
	out := []string{paint(w, nil, span{e.Value, l.bold})}
	switch {
	case e.Excluded:
		out = append(out, wrap(m.offLimits(e.Value)+" An exclusion beats everything else.", w, l.dim)...)
	case e.Name:
		out = append(out, l.dim.Render(e.Covers), "")
		addrs := "not confirmed yet"
		if len(e.Confirmed) > 0 {
			addrs = strings.Join(e.Confirmed, ", ")
		}
		out = append(out, l.fact(w, "Addresses", span{addrs, l.plain}))
		if len(e.Confirmed) == 0 {
			out = append(out, l.help("Rogue asks before the first run. Press c to look them up and confirm them.", w)...)
		}
	default:
		out = append(out, l.dim.Render(e.Covers))
	}
	return out
}

func (s *scopeEditor) drawHistory(m *Model, w, h int) []string {
	l := m.look
	out := []string{""}
	for _, v := range m.work.snap.Scope.History {
		out = append(out, ends(w, nil, []span{{"Version " + itoa(int(v.Number)), l.bold}}, []span{{"by " + v.By + ", " + v.At.Local().Format("2 Jan 2006 15:04"), l.dim}}))
		for _, c := range v.Changes {
			out = append(out, paint(w, nil, span{"  " + c, l.plain}))
		}
		out = append(out, "")
	}
	s.top = max(0, min(s.top, len(out)-h))
	return out[s.top:]
}
