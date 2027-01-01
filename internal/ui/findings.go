package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// findings is the board: needs review, confirmed and fixed.
type findings struct {
	chosen    int64
	discarded bool // show the discarded ones as a list
	top       int
	scroll    int // of the details
	details   bool
	filter    filter
}

func (f *findings) typing() bool { return f.filter.on }

func (f *findings) list(m *Model) (out []app.Finding) {
	for _, x := range m.work.snap.Findings {
		if x.Discarded == f.discarded && f.filter.match(x.ID, x.Title, x.Where(), x.Severity, x.Summary) {
			out = append(out, x)
		}
	}
	// By column, then the most serious first.
	rank := func(x app.Finding) int {
		return slices.IndexFunc(app.Severities, func(c app.Choice) bool { return c.Value == x.Severity })
	}
	slices.SortStableFunc(out, func(a, b app.Finding) int {
		if a.State != b.State && !f.discarded {
			return a.State - b.State
		}
		return rank(a) - rank(b)
	})
	return out
}

func (f *findings) current(list []app.Finding) (app.Finding, bool) {
	for _, x := range list {
		if x.Number == f.chosen {
			return x, true
		}
	}
	if len(list) == 0 {
		return app.Finding{}, false
	}
	return list[0], true
}

func (f *findings) choose(x app.Finding) { f.chosen, f.scroll = x.Number, 0 }

// step moves in the board. Up and down stay in a column.
func (f *findings) step(list []app.Finding, key string) {
	now, ok := f.current(list)
	if !ok {
		return
	}
	column := func(n int) (out []app.Finding) {
		for _, x := range list {
			if x.State == n {
				out = append(out, x)
			}
		}
		return out
	}
	mine := column(now.State)
	i := slices.IndexFunc(mine, func(x app.Finding) bool { return x.Number == now.Number })
	switch key {
	case "up", "k":
		f.choose(mine[max(0, i-1)])
	case "down", "j":
		f.choose(mine[min(len(mine)-1, i+1)])
	case "left", "right":
		by := 1
		if key == "left" {
			by = -1
		}
		for n := now.State + by; n >= 0 && n < len(app.FindingStates); n += by {
			if other := column(n); len(other) > 0 {
				f.choose(other[min(i, len(other)-1)])
				return
			}
		}
	}
}

func (f *findings) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	list := f.list(m)
	if f.filter.on {
		f.filter.key(k)
		return nil
	}
	key := k.String()
	switch key {
	case "esc":
		switch {
		case f.details:
			f.details = false
		case f.filter.text() != "":
			f.filter.clear()
		case f.discarded:
			f.discarded = false
		default:
			m.screen = m.work
		}
		return nil
	case "/":
		f.filter.start(m.look)
		return nil
	case "tab", "shift+tab":
		f.discarded, f.top = !f.discarded, 0
		return nil
	case "a":
		return m.askAgent()
	case "f":
		return m.newFinding(m.work.about())
	case "pgdown":
		f.scroll += 5
		return nil
	case "pgup":
		f.scroll = max(0, f.scroll-5)
		return nil
	case "up", "down", "left", "right", "j", "k":
		if f.details {
			f.scroll = max(0, scrollBy(k, f.scroll))
		} else if f.discarded {
			x, _ := f.current(list)
			at, _ := move(k, slices.IndexFunc(list, func(y app.Finding) bool { return y.Number == x.Number }), len(list))
			if len(list) > 0 {
				f.choose(list[at])
			}
		} else {
			f.step(list, key)
		}
		return nil
	}
	x, ok := f.current(list)
	if !ok {
		return nil
	}
	f.chosen = x.Number
	ws := m.work.ws
	switch key {
	case "enter":
		if m.w < twoPanes && !f.details {
			f.details = true
			return nil
		}
		if x.Discarded {
			return nil
		}
		if x.State == 0 {
			return f.confirm(m, x)
		}
	case "]":
		if x.Discarded {
			return nil
		}
		switch x.State {
		case 0:
			return f.confirm(m, x)
		case 1:
			return f.fixed(m, x)
		}
	case "[":
		if x.State > 0 && !x.Discarded {
			return m.ask(question{title: "Move " + x.ID + " back to Needs review?", yes: "Move it", no: "No", then: func(m *Model) tea.Cmd {
				return m.change(func(ctx context.Context) error { return ws.MoveFinding(ctx, x.Number, 0, 0) }, nil)
			}})
		}
	case "e":
		if !x.Discarded {
			d := x.FindingDraft
			d.Step = "review"
			return m.findingForm(&d)
		}
	case "s":
		if !x.Discarded {
			return f.severity(m, x)
		}
	case "o":
		if len(x.Evidence) > 0 {
			return m.showEvidence(x.Evidence[len(x.Evidence)-1])
		}
	case "x":
		if x.Discarded {
			return m.change(func(ctx context.Context) error { return ws.DiscardFinding(ctx, x.Number, false) }, func(m *Model) tea.Cmd {
				return m.say(x.ID + " is back on the board.")
			})
		}
		return m.ask(question{title: "Discard " + x.ID + "?", help: "It leaves the board and is kept, so that it is not suggested again. Tab shows discarded findings.", yes: "Discard", no: "Keep",
			then: func(m *Model) tea.Cmd {
				return m.change(func(ctx context.Context) error { return ws.DiscardFinding(ctx, x.Number, true) }, nil)
			}})
	}
	return nil
}

func (f *findings) confirm(m *Model, x app.Finding) tea.Cmd {
	ws := m.work.ws
	help := x.Title + ". Evidence: " + evidenceNames(x.Evidence) + "."
	if x.Uncertain != "" {
		help += " Not sure about: " + x.Uncertain
	}
	return m.ask(question{title: "Does the evidence support this?", help: help, yes: "Yes, confirm it", no: "No", then: func(m *Model) tea.Cmd {
		return m.change(func(ctx context.Context) error { return ws.MoveFinding(ctx, x.Number, 1, 0) }, func(m *Model) tea.Cmd {
			return m.say(x.ID + " is confirmed.")
		})
	}})
}

// fixed asks for the new check that shows the problem is gone.
func (f *findings) fixed(m *Model, x app.Finding) tea.Cmd {
	ws := m.work.ws
	var items []menuItem
	for _, e := range m.work.snap.Evidence {
		if e.Deleted || slices.Contains(x.Evidence, e.Number) || !e.At.After(x.Changed) || len(items) == 8 {
			continue
		}
		items = append(items, menuItem{e.ID + " " + e.Title, e.About + ", " + moment(e.At, m.opts.Now()), func(m *Model) tea.Cmd {
			return m.change(func(ctx context.Context) error { return ws.MoveFinding(ctx, x.Number, 2, e.Number) }, func(m *Model) tea.Cmd {
				return m.say(x.ID + " is fixed.")
			})
		}})
	}
	if len(items) == 0 {
		return m.tell("Fixed needs evidence from a new check. Run one on "+x.Where()+" first.", true)
	}
	m.push(&menu{title: "Which new check shows that " + x.ID + " is gone?", items: items, since: m.opts.Now()})
	return nil
}

func (f *findings) severity(m *Model, x app.Finding) tea.Cmd {
	ws := m.work.ws
	p := &menu{title: "How serious is " + x.ID + "?", since: m.opts.Now()}
	for i, c := range app.Severities {
		if c.Value == x.Severity {
			p.at = i
		}
		p.items = append(p.items, menuItem{c.Label, c.Help, func(m *Model) tea.Cmd {
			d := x.FindingDraft
			d.Severity = c.Value
			return m.change(func(ctx context.Context) error { return ws.ChangeFinding(ctx, d) }, nil)
		}})
	}
	m.push(p)
	return nil
}

func evidenceNames(numbers []int64) string {
	var out []string
	for _, n := range numbers {
		out = append(out, app.EvidenceID(n))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

func (l look) severity(s string) span {
	return span{s, map[string]lipgloss.Style{"high": l.danger, "medium": l.attention, "low": l.info}[s]}
}

func (f *findings) draw(m *Model, w, h int) []string {
	l, list := m.look, f.list(m)
	review := 0
	for _, x := range m.work.onBoard() {
		if x.State == 0 {
			review++
		}
	}
	view := 0
	if f.discarded {
		view = 1
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Findings", []string{"Board", "Discarded"}, view, plural(len(m.work.onBoard()), "finding", "findings")+", "+itoa(review)+" to review")...)
	body := h - len(rows) - 2
	x, ok := f.current(list)
	details := func(w, h int) []string {
		if !ok {
			return nil
		}
		return f.drawDetails(m, x, w, h)
	}
	board := func(w, h int) []string { return f.board(m, list, x.Number, w, h) }
	switch {
	case len(list) == 0:
		title, help := "No findings yet", "Press f on any port to write the first one."
		if f.discarded {
			title, help = "Nothing is discarded", "Findings you discard are kept here."
		} else if f.filter.text() != "" {
			title, help = "Nothing matches “"+f.filter.text()+"”", "Check the spelling, or press esc to see everything."
		}
		rows = append(rows, inset(block([]string{"", l.bold.Render(title), l.dim.Render(help)}, w-4, body), 2)...)
	case w < threePanes && w >= twoPanes:
		rows = append(rows, l.split(w, body, 40, false, board, details)...)
	default:
		rows = append(rows, l.split(w, body, max(42, w/4), f.details, board, details)...)
	}
	if f.filter.on || f.filter.text() != "" {
		rows[4] = block([]string{"  " + f.filter.draw(l, w-4, "")}, w, 1)[0]
	}
	var keys []hint
	switch {
	case !ok:
	case x.Discarded:
		keys = []hint{{"x", "take back"}, {"o", "evidence"}}
	default:
		first := []hint{{"enter", "confirm"}, {"]", "fixed"}, {"[", "back to review"}}[x.State]
		if w < twoPanes && !f.details {
			first = hint{"enter", "open"}
		}
		keys = []hint{first, {"e", "edit"}, {"x", "discard"}, {"s", "severity"}, {"o", "evidence"}}
	}
	keys = append(keys, hint{"f", "new"}, hint{"tab", "view"}, hint{"/", "filter"})
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

// board draws three columns where they fit, and one list otherwise.
func (f *findings) board(m *Model, list []app.Finding, chosen int64, w, h int) []string {
	l := m.look
	cards := func(list []app.Finding, w, h int, tall bool) []string {
		var out []string
		size := 2
		if tall {
			size = 4
		}
		at := max(0, slices.IndexFunc(list, func(x app.Finding) bool { return x.Number == chosen }))
		show := max(1, (h+1)/size)
		from := window(0, at, len(list), show)
		for i := from; i < min(len(list), from+show); i++ {
			x := list[i]
			on := x.Number == chosen
			sev := l.severity(x.Severity)
			if tall {
				by := ""
				if x.By != "you" {
					by = "  " + x.By
				}
				out = append(out, l.row(w, on, []span{{x.ID, l.dim}, {by, l.dim}}, []span{sev}), l.under(w, on, x.Title), l.under(w, on, x.Where()), "")
			} else {
				out = append(out, l.row(w, on, []span{{x.ID + " ", l.dim}, {x.Title, l.plain}}, []span{sev}), l.under(w, on, x.Where()+"  "+strings.ToLower(app.FindingStates[x.State])))
			}
		}
		if len(list) > show {
			out = append(out[:len(out)-1], l.dim.Render("   "+itoa(at+1)+" of "+itoa(len(list))))
		}
		return out
	}
	if f.discarded || w < 72 {
		return append([]string{""}, cards(list, w, h-1, false)...)
	}
	each := (w - 2) / 3
	var columns [][]string
	for i, name := range app.FindingStates {
		var mine []app.Finding
		for _, x := range list {
			if x.State == i {
				mine = append(mine, x)
			}
		}
		cw := each
		if i == 2 {
			cw = w - 2 - 2*each
		}
		head := []string{"", ends(cw, nil, []span{{" " + name, l.bold}}, []span{{itoa(len(mine)) + " ", l.dim}}), ""}
		columns = append(columns, block(append(head, cards(mine, cw, h-3, true)...), cw, h))
	}
	out := make([]string, h)
	bar := l.line.Render("│")
	for i := range out {
		out[i] = columns[0][i] + bar + columns[1][i] + bar + columns[2][i]
	}
	return out
}

func (f *findings) drawDetails(m *Model, x app.Finding, w, h int) []string {
	l := m.look
	out := []string{"", ends(w, nil, []span{{x.ID, l.dim}}, []span{{"written by " + x.By, l.dim}})}
	out = append(out, wrap(x.Title, w, l.bold)...)
	out = append(out, "", l.fact(w, "Severity", l.severity(x.Severity)), l.fact(w, "State", l.findingState(x)), l.fact(w, "Where", span{x.Where(), l.plain}),
		l.fact(w, "Evidence", span{evidenceNames(x.Evidence), l.plain}))
	part := func(title, text string) {
		if text != "" {
			out = append(append(out, l.rule(w), l.bold.Render(title)), wrap(text, w, l.plain)...)
		}
	}
	part("What it means", x.Summary)
	part("How sure are we?", x.Uncertain)
	part("Suggested fix", x.Fix)
	out = append(out, l.rule(w), l.bold.Render("History"))
	for _, c := range x.Changes {
		out = append(out, wrap(moment(c.At, m.opts.Now())+"  "+c.What+", by "+c.By, w, l.dim)...)
	}
	var foot []string
	if x.State == 0 && !x.Discarded {
		foot = []string{l.rule(w), l.bold.Render("Does the evidence support this?"), paint(w, nil, span{" Enter ", l.stamped}, span{" Yes, confirm it", l.plain})}
	}
	room := max(1, h-len(foot))
	f.scroll = max(0, min(f.scroll, len(out)-room))
	more := len(out) - f.scroll - room
	out = block(out[f.scroll:], w, room)
	if more > 0 {
		out[room-1] = l.dim.Render("pgdn for more")
	}
	return append(out, foot...)
}
