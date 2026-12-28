package ui

import (
	"slices"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

func (r *reportScreen) draw(m *Model, w, h int) []string {
	l, state := m.look, r.state(m)
	if w < twoPanes {
		state, _, _ = strings.Cut(state, "  ")
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Report", reportTabs, r.tab, state)...)
	body := h - len(rows) - 2
	keys := []hint{{"tab", "next pane"}, {"enter", "edit"}, {"a", "ask for a draft"}, {"^S", "save version"}, {"^E", "export"}, {"p", "preview"}, {"v", "versions"}, {"^O", "open in editor"}, {"n", "name it"}}
	switch {
	case r.err != "":
		rows = append(rows, inset(block(append([]string{""}, wrap(r.err, w-4, l.danger)...), w-4, body), 2)...)
	case r.data == nil:
		rows = append(rows, inset(block([]string{"", l.dim.Render("Reading…")}, w-4, body), 2)...)
	case r.tab == reportPreview:
		wide := previewWidth(w)
		rows = append(rows, inset(block(r.down(drawDoc(l, r.data.Preview(r.text), wide, r.written(l, wide)), body), w-4, body), 2)...)
		keys = []hint{{"↑↓", "scroll"}, {"p", "write"}, {"v", "versions"}, {"^S", "save version"}, {"^E", "export"}}
	case r.tab == reportVersions:
		rows = append(rows, l.split(w, body, w*3/5, r.details,
			func(w, h int) []string { return r.drawVersions(m, w, h) },
			func(w, h int) []string { return r.drawVersion(m, w, h) })...)
		keys = []hint{{"↑↓", "move"}, {"u", "go on from this one"}, {"pgdn", "scroll"}, {"v", "write"}}
		if w < twoPanes {
			keys = slices.Insert(keys, 1, hint{"enter", "read"})
		}
	default:
		rows = append(rows, r.drawWrite(m, w, body)...)
	}
	if r.aside && r.tab == reportWrite {
		keys = []hint{{"tab", "next pane"}, {"↑↓", "move"}, {"enter", "choose"}, {"^E", "export"}}
	}
	right := []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}}
	if r.area != nil {
		keys, right = []hint{{"^S", "save version"}, {"^O", "open in editor"}}, []hint{{"^K", "search"}, {"esc", "done"}}
	}
	return append(rows, l.footer(w, keys, right)...)
}

// down scrolls, and stops at the end.
func (r *reportScreen) down(rows []string, h int) []string {
	r.scroll = max(0, min(r.scroll, len(rows)-h))
	return rows[r.scroll:]
}

// state says whether the text is safe.
func (r *reportScreen) state(m *Model) string {
	if r.data == nil {
		return ""
	}
	last, now := r.data.Last(), m.opts.Now()
	switch {
	case r.drafting:
		return "The agent is writing"
	case r.unkept():
		return "Draft"
	case r.data.Unsaved:
		return "Draft  kept " + ago(r.data.At, now)
	case last != nil:
		return "Version " + itoa(int(last.Number)) + "  saved " + ago(last.At, now)
	}
	return "Not started"
}

// drawWrite shows up to three panes: the sections, one of them, and what to
// check. A small window shows one at a time.
func (r *reportScreen) drawWrite(m *Model, w, h int) []string {
	list := func(w, h int) []string { return r.drawSections(m, w) }
	text := func(w, h int) []string { return r.drawText(m, w, h) }
	checks := func(w, h int) []string {
		rows := append(r.drawChecks(m, w), "")
		more, cursor := r.out.draw(m, w, r.aside)
		if rows = append(rows, more...); !r.aside {
			return rows
		}
		// What the cursor is on stays visible. The first row brings the checks
		// back, and the last one shows the button.
		cursor += len(rows) - len(more)
		switch r.scroll = window(r.scroll, cursor, len(rows), h); r.out.at {
		case 0:
			r.scroll = max(0, cursor-h+1)
		case r.out.rows() - 1:
			r.scroll = cursor
		}
		return r.down(rows, h)
	}
	l := m.look
	switch {
	case w >= threePanes:
		const left, right = 32, 44
		a, b := inset(block(list(left-2, h), left-2, h), 1), l.split(w-left-1, h, right, false, func(w, h int) []string { return inset(text(w-2, h), 1) }, checks)
		for i := range a {
			a[i] += l.line.Render("│") + b[i]
		}
		return a
	case r.aside:
		return l.split(w, h, w-31, true, list, checks)
	}
	return l.split(w, h, w-31, r.area != nil, list, text)
}

func (r *reportScreen) drawSections(m *Model, w int) []string {
	l := m.look
	out := []string{l.dim.Render("Sections")}
	for i, name := range app.ReportSections {
		n := r.data.Filled(i)
		if s := app.ReportSection(&r.text, i); s != nil && i != 2 {
			n = len(strings.TrimSpace(*s))
		}
		right := span{"", l.dim}
		switch {
		case i == 2 || i == 4:
			right.text = itoa(n)
		case n == 0:
			right = span{"empty", l.attention}
		}
		out = append(out, l.row(w, i == r.section && !r.aside, []span{{name, l.plain}}, []span{right}))
	}
	out = append(out, "", l.dim.Render("Saved versions"))
	for i, v := range r.data.Versions {
		if i == 5 {
			break
		}
		name := "Version " + itoa(int(v.Number))
		if v.By != "you" {
			name += ", agent’s"
		}
		out = append(out, ends(w, nil, []span{{"  " + name, l.plain}}, []span{{moment(v.At, m.opts.Now()), l.dim}}))
	}
	if len(r.data.Versions) == 0 {
		out = append(out, l.dim.Render("  None yet. ^S saves one."))
	}
	return out
}

func (r *reportScreen) drawText(m *Model, w, h int) []string {
	l := m.look
	doc := r.data.Doc(app.ReportText{Title: r.text.Title, For: r.text.For}, nil)
	out := append(wrap(doc[0].Text, w, l.bold), wrap(doc[1].Text, w, l.dim)...)
	out = append(out, "", l.bold.Render(app.ReportSections[r.section]))
	hint := ""
	if r.area != nil {
		out = append(out, framedArea(r.area, l, w, max(3, h-len(out)-3))...)
		return append(out, l.dim.Render("Kept as you type. An empty line starts a new paragraph."))
	}
	switch text := app.ReportSection(&r.text, r.section); {
	case text == nil:
		hint = "This list fills itself in with the evidence behind the findings."
	case strings.TrimSpace(*text) != "":
		out = append(out, wrap(*text, w, l.plain)...)
	case r.section == 2:
		out = append(out, l.dim.Render("Press enter to write something above the table."))
	default:
		out = append(out, wrap(sectionHelp[r.section], w, l.dim)...)
	}
	switch r.section {
	case 1:
		hint = "Who gave permission, the dates and the scope are added for you."
	case 2:
		hint = "The findings table fills itself in. You write everything else, or ask the agent for a first draft."
	}
	if own := drawDoc(l, r.data.Added(r.text, r.section), w, nil); len(own) > 0 {
		out = append(append(out, ""), own...)
	}
	if hint != "" {
		out = append(append(out, ""), wrap(hint, w, l.dim)...)
	}
	if !r.aside {
		out = r.down(out, h)
	}
	return out
}

// sectionHelp stands in a section that is still empty.
var sectionHelp = map[int]string{
	0: "In two or three sentences: what was tested, and how bad is it? Someone without technical knowledge reads this first. Press enter to write.",
	1: "How did you test, and what did you not look at? Press enter to write.",
	3: "What is already done right? It is fair to say so, and it shows what not to change. Press enter to write.",
}

func (r *reportScreen) drawChecks(m *Model, w int) []string {
	l := m.look
	out := []string{l.bold.Render("Before you send it")}
	for _, c := range r.data.Checks {
		mark := span{"✓ ", l.good}
		if c.Serious {
			mark = span{"✗ ", l.danger}
		} else if !c.OK {
			mark = span{"! ", l.attention}
		}
		for i, line := range wrap(c.What, w-2, l.plain) {
			if i > 0 {
				mark.text = "  "
			}
			out = append(out, mark.style.Render(mark.text)+line)
		}
		if c.More != "" {
			for _, line := range wrap(c.More, w-2, l.dim) {
				out = append(out, "  "+line)
			}
		}
	}
	return out
}

func (r *reportScreen) drawVersions(m *Model, w, h int) []string {
	l, list := m.look, r.data.Versions
	if len(list) == 0 {
		return append([]string{"", l.bold.Render("No version yet")}, wrap("^S saves what you wrote as a version. A version never changes, so you can always see what you sent.", w, l.dim)...)
	}
	at := r.versionAt()
	r.top = window(r.top, at, len(list), h-1)
	out := []string{""}
	for i := r.top; i < min(len(list), r.top+h-1); i++ {
		v, by := list[i], span{"  by you", l.dim}
		if v.By != "you" {
			by = span{"  by " + v.By, l.info}
		}
		out = append(out, l.row(w, i == at, []span{{"Version " + itoa(int(v.Number)), l.plain}, by}, []span{{moment(v.At, m.opts.Now()), l.dim}}))
	}
	return out
}

func (r *reportScreen) drawVersion(m *Model, w, h int) []string {
	l := m.look
	if len(r.data.Versions) == 0 {
		return nil
	}
	v := r.data.Versions[r.versionAt()]
	out := []string{"", l.bold.Render("Version "+itoa(int(v.Number))) + l.dim.Render("  "+dayAndTime(v.At, m.opts.Now()))}
	if v.By != "you" {
		out = append(out, wrap("The agent wrote this. It is not exported until you go on from it and save it as yours.", w, l.info)...)
	}
	if s := v.Since(); s != "" {
		out = append(out, wrap("Findings since then: "+s+".", w, l.attention)...)
	}
	out = append(out, l.rule(w))
	return append(out, r.down(drawDoc(l, r.data.Doc(v.Text, nil), w, nil), max(1, h-len(out)))...)
}

// drawDoc draws a report for the terminal. written draws the sections that are
// in one piece, if there are any.
func drawDoc(l look, doc []app.Block, w int, written func(string) []string) (out []string) {
	gap := func() {
		if len(out) > 0 {
			out = append(out, "")
		}
	}
	for _, b := range doc {
		gap()
		switch b.Kind {
		case app.TitleBlock:
			out = append(out, wrap(b.Text, w, l.mark)...)
		case app.HeadingBlock:
			out = append(append(out, wrap(b.Text, w, l.bold)...), l.rule(w))
		case app.SmallerBlock:
			out = append(out, wrap(b.Text, w, l.bold)...)
		case app.WarningBlock:
			out = append(out, wrap(b.Text, w, l.danger)...)
		case app.WrittenBlock:
			out = append(out, written(b.Text)...)
		case app.TextBlock:
			out = append(out, wrap(b.Text, w, l.plain)...)
		case app.ListBlock:
			for _, r := range b.Rows {
				for i, line := range wrap(r[0], w-2, l.plain) {
					out = append(out, [...]string{l.dim.Render("• "), "  "}[min(i, 1)]+line)
				}
			}
		case app.FactsBlock:
			for _, r := range b.Rows {
				out = append(out, l.factWrap(w, r[0], r[1], l.plain)...)
			}
		case app.TableBlock:
			out = append(out, l.table(b, w)...)
		}
	}
	return out
}

// table gives each column what it needs, and takes from the widest until
// everything fits. Long cells go on below.
func (l look) table(b app.Block, w int) (out []string) {
	size := make([]int, len(b.Head))
	for _, r := range append([][]string{b.Head}, b.Rows...) {
		for i, cell := range r {
			size[i] = max(size[i], cellWidth(app.Escape(cell)))
		}
	}
	for {
		all, widest := 2*(len(size)-1), 0
		for i, n := range size {
			if all += n; n > size[widest] {
				widest = i
			}
		}
		if all <= w || size[widest] <= 4 {
			break
		}
		size[widest]--
	}
	line := func(cells []string, st lipgloss.Style) {
		parts, high := make([][]string, len(cells)), 0
		for i, cell := range cells {
			parts[i] = wrap(cell, size[i], st)
			high = max(high, len(parts[i]))
		}
		for y := range high {
			row := ""
			for i := range cells {
				text := ""
				if y < len(parts[i]) {
					text = parts[i][y]
				}
				row += paintTo(text, size[i])
				if i < len(cells)-1 {
					row += "  "
				}
			}
			out = append(out, row)
		}
	}
	line(b.Head, l.dim)
	for _, r := range b.Rows {
		line(r, l.plain)
	}
	return out
}
