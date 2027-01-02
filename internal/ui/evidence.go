package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// evidence shows saved results: readable views, and the original.
type evidence struct {
	chosen  int64
	top     int // of the list
	inText  bool
	wanted  string   // the view that the operator chose
	hasLaid bool     // of the last one that was read, so that no tab blinks
	parsed  bool     // the same
	sent    []string // what the AI would see. nil until it is asked for
	line    int      // the marked line
	scroll  int
	row     int // of the marked line, if it is taller than the screen
	skip    int // rows of the first line that are above the screen
	room    int
	broken  broken
	doc     app.Document
	err     string
	loading bool
	filter  filter
	find    filter
}

// showEvidence opens one piece of evidence, or the newest.
func (m *Model) showEvidence(n int64) tea.Cmd {
	e := &evidence{chosen: n, inText: n != 0}
	if n == 0 && len(m.work.snap.Evidence) > 0 {
		e.chosen = m.work.snap.Evidence[0].Number
	}
	m.screen = e
	return e.load(m)
}

func (e *evidence) load(m *Model) tea.Cmd {
	n, ws := e.chosen, m.work.ws
	e.doc, e.err, e.line, e.scroll, e.loading, e.sent = app.Document{}, "", 0, 0, n != 0, nil
	e.row, e.skip, e.broken = 0, 0, broken{}
	if n == 0 {
		return nil
	}
	return task(m, func(ctx context.Context) (app.Document, error) { return ws.ReadLaidOut(ctx, n) }, func(m *Model, d app.Document, err error) tea.Cmd {
		if n != e.chosen {
			return nil
		}
		e.loading = false
		if err != nil {
			e.err = sentence(err.Error())
			return nil
		}
		e.doc, e.hasLaid, e.parsed = d, d.Laid != nil, d.Parsed
		return e.send(m)
	})
}

// send works out what the AI would see, once that view is open.
func (e *evidence) send(m *Model) tea.Cmd {
	n, ws := e.chosen, m.work.ws
	if e.view() != aiView || e.sent != nil || n == 0 {
		return nil
	}
	return task(m, func(ctx context.Context) ([]string, error) { return ws.EvidenceForAI(ctx, n) }, func(m *Model, text []string, err error) tea.Cmd {
		if n != e.chosen {
			return nil
		}
		if e.sent = text; err != nil {
			return m.problem(err)
		}
		return nil
	})
}

func (e *evidence) typing() bool { return e.filter.on || e.find.on }

func (e *evidence) list(m *Model) (out []app.Evidence) {
	for _, x := range m.work.snap.Evidence {
		if e.filter.match(x.ID, x.Title, x.About, x.Command) {
			out = append(out, x)
		}
	}
	return out
}

func (e *evidence) at(list []app.Evidence) int {
	for i, x := range list {
		if x.Number == e.chosen {
			return i
		}
	}
	return 0
}

func (e *evidence) matches() (out []int) {
	want := strings.ToLower(e.find.text())
	if want == "" {
		return nil
	}
	for i := range e.count() {
		if strings.Contains(strings.ToLower(e.lineAt(i)), want) {
			out = append(out, i)
		}
	}
	return out
}

// jump goes to the next match, or the one before.
func (e *evidence) jump(back bool) {
	found := e.matches()
	if len(found) == 0 {
		return
	}
	next := found[0]
	if back {
		next = found[len(found)-1]
	}
	for i := range found {
		if !back && found[i] > e.line {
			next = found[i]
			break
		}
		if j := found[len(found)-1-i]; back && j < e.line {
			next = j
			break
		}
	}
	e.line = next
	e.toHit()
}

func (e *evidence) point(m *Model, x int) {
	list, _ := m.wide.listWidth(m.w)
	e.inText = m.w < twoPanes && e.inText || m.w >= twoPanes && x > list+1
}

// edges is the line between the list and the text.
func (e *evidence) edges(m *Model) []edge {
	if m.w < twoPanes {
		return nil
	}
	now, most := m.wide.listWidth(m.w)
	keys := 1
	if e.inText {
		keys = -1
	}
	return []edge{{name: listEdge, x: now, top: 4, now: now, least: leastLeft, most: most, keys: keys}}
}

func (e *evidence) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	list := e.list(m)
	if e.filter.on {
		e.filter.key(k)
		if list = e.list(m); len(list) > 0 && list[e.at(list)].Number != e.chosen {
			e.chosen = list[e.at(list)].Number
			return e.load(m)
		}
		return nil
	}
	if e.find.on {
		e.find.key(k)
		if found := e.matches(); len(found) > 0 {
			e.line = found[0]
			e.toHit()
		}
		return nil
	}
	switch k.String() {
	case "esc":
		switch {
		case e.find.text() != "":
			e.find.clear()
		case e.inText:
			e.inText = false
		case e.filter.text() != "":
			e.filter.clear()
		default:
			m.screen = m.work
		}
		return nil
	case "tab", "shift+tab":
		by := 1
		if k.String() != "tab" {
			by = -1
		}
		e.turn(by)
		return e.send(m)
	case "enter", "right":
		e.inText = e.chosen != 0
		return nil
	case "left":
		e.inText = false
		return nil
	case "/":
		if e.inText {
			e.find.start(m.look)
		} else {
			e.filter.start(m.look)
		}
		return nil
	case "i":
		return m.importScan()
	case "a":
		return m.askAgent()
	case "f":
		return e.finding(m)
	case "c":
		if e.inText && e.line < e.count() {
			return tea.Batch(tea.SetClipboard(e.lineAt(e.line)), m.say("The line was sent to your clipboard."))
		}
	case "n", "N":
		if e.inText {
			e.jump(k.String() == "N")
		}
		return nil
	}
	if e.inText {
		at, ok := move(k, e.line, e.count())
		if !ok {
			return nil
		}
		if key := k.String(); key == "home" || key == "end" || !e.within(steps(k)) {
			e.line, e.row = at, 0
		}
		return nil
	}
	if at, ok := move(k, e.at(list), len(list)); ok && len(list) > 0 && list[at].Number != e.chosen {
		e.chosen = list[at].Number
		return e.load(m)
	}
	return nil
}

// finding starts a finding with this evidence, about the port on the marked
// line if there is one.
func (e *evidence) finding(m *Model) tea.Cmd {
	list := e.list(m)
	if len(list) == 0 {
		return nil
	}
	x := list[e.at(list)]
	if x.Deleted {
		return m.tell("The content of "+x.ID+" was deleted, so it proves nothing.", true)
	}
	var t app.Target
	var p app.Port
	for _, known := range m.work.snap.Targets {
		if known.Name == x.About {
			t = known
		}
	}
	if e.inText && e.line < len(e.doc.Reader) && e.view() == readerView {
		host := t.Name
		for _, line := range e.doc.Reader[:e.line] {
			for _, known := range m.work.snap.Targets {
				if line == known.Name {
					host, t = known.Name, known
				}
			}
		}
		word, _, _ := strings.Cut(e.doc.Reader[e.line], " ")
		for _, known := range m.work.snap.Ports {
			if known.Host == host && known.Name() == word {
				p = known
			}
		}
	}
	return m.newFinding(t, p, x.ID)
}

func (e *evidence) draw(m *Model, w, h int) []string {
	l, list := m.look, e.list(m)
	rows := append(m.work.header(m, w), l.tabs(w, "Evidence", e.views(), slices.Index(e.views(), e.view()), plural(len(m.work.snap.Evidence), "item", "items"))...)
	body := h - len(rows) - 2
	left := func(w, h int) []string { return e.drawList(m, list, w, h) }
	right := func(w, h int) []string { return e.drawText(m, list, w, h) }
	if w < twoPanes {
		rows = append(rows, l.split(w, body, 0, e.inText, left, right)...)
	} else {
		list, _ := m.wide.listWidth(w)
		rows = append(rows, l.splitBy(m.divider(listEdge), w, body, w-1-list, true, left, right)...)
	}
	keys := []hint{{"↑↓", "choose"}, {"enter", "read"}, {"tab", "view"}, {"f", "finding"}, {"i", "import"}, {"/", "filter"}}
	if e.inText {
		keys = []hint{{"↑↓", "line"}, {"/", "find"}, {"tab", "view"}, {"a", "ask"}, {"f", "finding from this"}, {"c", "copy"}}
		if e.find.text() != "" {
			keys = append([]hint{{"n", "next"}, {"N", "previous"}}, keys...)
		}
	}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (e *evidence) drawList(m *Model, list []app.Evidence, w, h int) []string {
	l := m.look
	out := []string{"", e.filter.draw(l, w, "newest first"), ""}
	if len(m.work.snap.Evidence) == 0 {
		return append(append(out, l.bold.Render("No evidence yet")), l.help("Scan results appear here. Press i to import a scan.", w)...)
	}
	at := e.at(list)
	room := max(1, (h-len(out)+1)/3)
	e.top = window(e.top, at, len(list), room)
	for i := e.top; i < min(len(list), e.top+room); i++ {
		x := list[i]
		out = append(out, l.rowIn(w, i == at, !e.inText, []span{{x.Title, l.plain}}, []span{{x.ID, l.dim}}))
		about := x.About
		if x.Deleted {
			about = "deleted"
		} else if x.Incomplete {
			about += " incomplete"
		}
		second := ends(w-4, nil, []span{{about, l.dim}}, []span{{moment(x.At, m.opts.Now()), l.dim}})
		out = append(out, l.under(w, i == at, unstyled(second)), "")
	}
	return out
}

func (e *evidence) drawText(m *Model, list []app.Evidence, w, h int) []string {
	l := m.look
	if len(list) == 0 {
		return nil
	}
	x := list[e.at(list)]
	out := []string{"", ends(w, nil, []span{{x.ID + " " + x.Title, l.bold}}, []span{{moment(x.At, m.opts.Now()), l.dim}})}
	if x.Command != "" {
		out = append(out, l.fact(w, "Command", span{codes(x.Command), l.plain}))
	}
	label, by := "Run by", span{x.By + ", on " + x.Host, l.plain}
	if x.Command == "" {
		label, by.text = "Added by", x.By+", from a file"
	}
	out = append(out, l.fact(w, label, by))
	if len(x.Findings) > 0 {
		out = append(out, l.fact(w, "Used by", span{strings.Join(x.Findings, ", "), l.plain}))
	}
	out = append(out, l.rule(w))
	switch {
	case x.Deleted:
		return append(out, wrap("The content was deleted on "+x.DeletedOn+" by "+x.DeletedBy+". The record stays.", w, l.attention)...)
	case e.err != "":
		return append(out, wrap(e.err, w, l.danger)...)
	case e.loading:
		return append(out, l.dim.Render("Reading…"))
	}
	found := e.matches()
	if e.find.on || e.find.text() != "" {
		nth := 0
		for i, f := range found {
			if f == e.line {
				nth = i + 1
			}
		}
		count := "no match"
		if len(found) > 0 {
			count = "match " + itoa(nth) + " of " + itoa(len(found))
		}
		line := e.find.draw(l, w-20, "")
		out = append(out, block([]string{line}, w-20, 1)[0]+ends(20, nil, nil, []span{{count, l.dim}}))
	}
	total, last := e.count(), 0
	room := max(1, h-len(out)-2)
	want := strings.ToLower(e.find.text())
	if e.view() == laidView && total > 0 {
		var rows []string
		rows, last = e.drawLaid(l, w, room, want)
		out = append(out, rows...)
	} else {
		e.scroll = window(e.scroll, e.line, total, room)
		digits := len(itoa(total))
		for i := e.scroll; i < min(total, e.scroll+room); i++ {
			number := itoa(i + 1)
			number = spaces(digits-len(number)) + number + " "
			out = append(out, l.textLine(w, number, e.lineAt(i), want, e.inText && i == e.line))
		}
		last = e.scroll + room - 1
	}
	out = block(out, w, h-2)
	where := "lines " + itoa(min(total, e.scroll+1)) + "–" + itoa(min(total, last+1)) + " of " + itoa(total)
	return append(out, l.rule(w), ends(w, nil, e.saved(l, x.Incomplete), []span{{where, l.dim}}))
}

// textLine draws a numbered line and marks what was searched for.
func (l look) textLine(w int, number, text, want string, marked bool) string {
	spans := []span{{number + " ", l.dim}}
	if marked {
		spans[0] = span{"›" + number, l.key}
	} else {
		spans[0] = span{" " + number, l.dim}
	}
	hit := l.plain.Background(l.attention.GetForeground()).Foreground(l.line.GetForeground())
	for want != "" {
		i := strings.Index(strings.ToLower(text), want)
		if i < 0 || i+len(want) > len(text) {
			break
		}
		spans = append(spans, span{text[:i], l.plain}, span{text[i : i+len(want)], hit})
		text = text[i+len(want):]
	}
	return paint(w, nil, append(spans, span{text, l.plain})...)
}

// importScan asks for a file, shows what it holds, and adds it after a yes.
func (m *Model) importScan() tea.Cmd {
	w := m.work
	p := &prompt{title: "Which scan do you want to import?", help: "Type its path, or drop the file on this window. nmap XML, ffuf and nuclei JSON, and gobuster text.", does: "look at it", field: newField(m.look, "", "~/Downloads/monday-scan.xml").forPath(app.PathToFile), size: 80}
	p.use = func(m *Model, file string) tea.Cmd {
		return task(m, func(ctx context.Context) (app.Imported, error) { return w.ws.LookAt(ctx, file) }, func(m *Model, got app.Imported, err error) tea.Cmd {
			if err != nil {
				p.err = sentence(err.Error())
				return nil
			}
			m.pop()
			if got.Before {
				return tea.Batch(m.say("This file is already here as "+got.Evidence+". Nothing changed."), m.showEvidence(evidenceNumber(got.Evidence)))
			}
			help := []string{"Nothing is added until you say so."}
			if !got.Scanned.IsZero() {
				help = append(help, "Scanned "+got.Scanned.Local().Format("2 January 2006, 15:04")+".")
			}
			help = append(help, "Hosts: "+itoa(got.Hosts)+". Open ports: "+itoa(got.Open)+", of which "+itoa(got.New)+" are new.")
			if got.Pages+got.Leads > 0 {
				help = append(help, "Pages: "+itoa(got.Pages)+". Possible issues: "+itoa(got.Leads)+".")
			}
			if len(got.Review) > 0 {
				help = append(help, few(got.Review)+": not in scope. Added as needs review, and nothing will contact it.")
			}
			if len(got.Excluded) > 0 {
				help = append(help, few(got.Excluded)+": excluded. Kept in the original only.")
			}
			return m.ask(question{title: "This looks like " + article(got.Format) + " scan. Import it?", help: strings.Join(help, "\n"), yes: "Import", no: "No", then: func(m *Model) tea.Cmd {
				var done app.Imported
				return m.change(func(ctx context.Context) (err error) { done, err = w.ws.Import(ctx, file); return err }, func(m *Model) tea.Cmd {
					return tea.Batch(m.say("Imported as "+done.Evidence+"."), m.showEvidence(evidenceNumber(done.Evidence)))
				})
			}})
		})
	}
	m.push(p)
	return nil
}

func article(s string) string {
	if s != "" && strings.ContainsRune("aeiofnm", rune(s[0])) {
		return "an " + s
	}
	return "a " + s
}

func few(list []string) string {
	if len(list) > 5 {
		return strings.Join(list[:5], ", ") + " and " + itoa(len(list)-5) + " more"
	}
	return strings.Join(list, ", ")
}
