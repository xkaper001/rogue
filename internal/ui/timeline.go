package ui

import (
	"context"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// timeline shows what happened, newest first, and what a scan saw differently.
type timeline struct {
	data    *app.Timeline
	err     string
	view    int
	who     int
	chosen  int64
	top     int
	with    int64 // the scan to compare with, or 0 for the one before
	details bool  // in a small window: the right side is open
	scroll  int
	filter  filter
}

var (
	timelineViews = []string{"Everything", "Changes", "Notes"}
	everyone      = []string{"Everyone", "you", "the agent", "Rogue"}
)

func (m *Model) showTimeline() tea.Cmd {
	t := &timeline{}
	m.screen = t
	return t.refresh(m)
}

// refresh reads the log again. It happens when the screen opens and when the
// case changes.
func (t *timeline) refresh(m *Model) tea.Cmd {
	return task(m, m.work.ws.Timeline, func(_ *Model, d *app.Timeline, err error) tea.Cmd {
		if t.err = ""; err != nil {
			t.err = sentence(err.Error())
			return nil
		}
		t.data = d
		return nil
	})
}

func (t *timeline) typing() bool { return t.filter.on }

func (t *timeline) list() (out []app.Event) {
	if t.data == nil {
		return nil
	}
	for _, e := range t.data.Events {
		if t.view == 1 && !e.Changed || t.view == 2 && e.Kind != app.NoteEvent || t.who > 0 && e.By != everyone[t.who] {
			continue
		}
		if t.filter.match(e.Text, e.Kind, e.Ref) {
			out = append(out, e)
		}
	}
	return out
}

func (t *timeline) at(list []app.Event) int {
	return max(0, slices.IndexFunc(list, func(e app.Event) bool { return e.ID == t.chosen }))
}

func (t *timeline) choose(e app.Event) { t.chosen, t.with, t.scroll = e.ID, 0, 0 }

func (t *timeline) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if t.filter.on {
		t.filter.key(k)
		return nil
	}
	list := t.list()
	switch k.String() {
	case "esc":
		switch {
		case t.details:
			t.details = false
		case t.filter.text() != "":
			t.filter.clear()
		default:
			m.screen = m.work
		}
		return nil
	case "tab":
		t.view = (t.view + 1) % len(timelineViews)
		return nil
	case "shift+tab":
		t.view = (t.view + len(timelineViews) - 1) % len(timelineViews)
		return nil
	case "/":
		t.filter.start(m.look)
		return nil
	case "w":
		t.who = (t.who + 1) % len(everyone)
		return nil
	case "n":
		return m.writeNote()
	}
	if len(list) == 0 {
		return nil
	}
	e := list[t.at(list)]
	switch k.String() {
	case "enter":
		if m.w < twoPanes && !t.details {
			t.choose(e)
			t.details = true
			return nil
		}
		return t.open(m, e)
	case "v":
		return t.another(m, e)
	case "pgdown":
		t.scroll += 5
		return nil
	case "pgup":
		t.scroll -= 5
		return nil
	}
	if t.details {
		t.scroll = max(0, scrollBy(k, t.scroll))
		return nil
	}
	if at, ok := move(k, t.at(list), len(list)); ok && list[at].ID != e.ID {
		t.choose(list[at])
	}
	return nil
}

// open shows what an event is about.
func (t *timeline) open(m *Model, e app.Event) tea.Cmd {
	switch {
	case e.Finding != 0:
		f := &findings{chosen: e.Finding}
		for _, x := range m.work.snap.Findings {
			f.discarded = f.discarded || x.Number == e.Finding && x.Discarded
		}
		m.screen = f
	case e.Evidence != 0:
		return m.showEvidence(e.Evidence)
	case e.Kind == "scope":
		m.screen = &scopeEditor{}
	case e.Kind == app.ScanEvent || e.Kind == "action":
		m.screen = &jobs{}
	}
	return nil
}

// another asks which earlier scan to compare with.
func (t *timeline) another(m *Model, e app.Event) tea.Cmd {
	var items []menuItem
	for _, s := range t.data.Earlier(e.Evidence) {
		if len(items) < 10 {
			items = append(items, menuItem{s.ID + " " + s.Title, dayAndTime(s.At, m.opts.Now()), func(*Model) tea.Cmd {
				t.with, t.scroll = s.Evidence, 0
				return nil
			}})
		}
	}
	if len(items) == 0 {
		return m.say("There is no earlier scan of the same host.")
	}
	m.push(&menu{title: "Compare " + e.Ref + " with which earlier scan?", items: items, since: m.opts.Now()})
	return nil
}

// writeNote asks for a note and keeps it as evidence.
func (m *Model) writeNote() tea.Cmd {
	p := &prompt{title: "What do you want to note?", help: "It is saved as evidence, with the time. A password in it stays in the original only if Rogue knows it.", does: "save",
		field: newField(m.look, "", "The client says testing may go on this evening"), size: 90}
	p.use = func(m *Model, text string) tea.Cmd {
		ws := m.work.ws
		id := ""
		return task(m, func(ctx context.Context) (_ struct{}, err error) {
			id, err = ws.SaveNote(ctx, text)
			return struct{}{}, err
		}, func(m *Model, _ struct{}, err error) tea.Cmd {
			if err != nil {
				p.err = sentence(err.Error())
				return nil
			}
			m.pop()
			return tea.Batch(m.work.reload(m), m.say("Saved as "+id+"."))
		})
	}
	m.push(p)
	return nil
}

// day names a day the way people do.
func day(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	switch t.Format(time.DateOnly) {
	case now.Format(time.DateOnly):
		return "Today"
	case now.AddDate(0, 0, -1).Format(time.DateOnly):
		return "Yesterday"
	}
	if t.Year() == now.Year() {
		return t.Format("Monday 2 January")
	}
	return t.Format("2 January 2006")
}

func dayAndTime(t, now time.Time) string {
	d := day(t, now)
	if d == "Today" || d == "Yesterday" {
		d = strings.ToLower(d)
	}
	return d + ", " + t.Local().Format("15:04")
}

func (t *timeline) draw(m *Model, w, h int) []string {
	l, list := m.look, t.list()
	right := plural(len(list), "event", "events")
	if w >= twoPanes {
		right = everyone[t.who] + "  " + right
	} else if t.who > 0 {
		right = everyone[t.who]
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Timeline", timelineViews, t.view, sentence(right))...)
	body := h - len(rows) - 2
	size := 38
	if w >= threePanes {
		size = max(44, w*3/10)
	}
	rows = append(rows, l.split(w, body, size, t.details,
		func(w, h int) []string { return t.drawList(m, list, w, h) },
		func(w, h int) []string { return t.drawDetails(m, list, w, h) })...)
	keys := []hint{{"↑↓", "move"}, {"enter", "open"}, {"tab", "view"}, {"n", "note"}, {"/", "filter"}, {"w", "who"}, {"v", "compare another"}}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (l look) event(kind string) span {
	switch kind {
	case app.FindingEvent:
		return span{kind, l.attention}
	case app.FixedEvent:
		return span{kind, l.good}
	case app.NoteEvent:
		return span{kind, l.key.Bold(false)}
	}
	return span{kind, l.dim}
}

func (t *timeline) drawList(m *Model, list []app.Event, w, h int) []string {
	l, now := m.look, m.opts.Now()
	var foot []string
	if h > 20 {
		foot = append([]string{""}, l.framed(paint(w-4, nil, span{"n", l.key}, span{" write a note", l.dim}), false)...)
	}
	head := []string{""}
	if t.filter.on || t.filter.text() != "" {
		head = []string{"", t.filter.draw(l, w, ""), ""}
	}
	room := h - len(head) - len(foot)
	var out []string
	switch {
	case t.err != "":
		out = wrap(t.err, w, l.danger)
	case t.data == nil:
		out = []string{l.dim.Render("Reading…")}
	case len(list) == 0:
		title, help := t.nothing()
		out = append([]string{l.bold.Render(title)}, l.help(help, w)...)
	default:
		out = t.lines(l, now, list, w, room)
	}
	return append(append(head, block(out, w, room)...), foot...)
}

func (t *timeline) nothing() (title, help string) {
	switch {
	case t.filter.text() != "" || t.who > 0:
		return "Nothing matches", "Press w for everyone, or esc to clear the filter."
	case t.view == 1:
		return "No changes yet", "A scan is listed here once it sees something else than the one before it of the same host."
	case t.view == 2:
		return "No notes yet", "Press n to write down what no tool can know."
	}
	return "Nothing happened yet", "Everything you and the agent do appears here."
}

// lines draws the events under the day they belong to.
func (t *timeline) lines(l look, now time.Time, list []app.Event, w, room int) []string {
	count := map[string]int{}
	for _, e := range list {
		count[day(e.At, now)]++
	}
	at, mine := t.at(list), 0
	var out []string
	last := ""
	// Only what is near the chosen one can be seen, so a long log stays quick.
	from, to := max(0, at-2*room), min(len(list), at+2*room)
	if from > 0 {
		last = day(list[from-1].At, now)
	}
	for i := from; i < to; i++ {
		e := list[i]
		if d := day(e.At, now); d != last {
			if last != "" {
				out = append(out, l.between())
			}
			out = append(out, ends(w, nil, []span{{"  " + caps(d), l.plain}}, []span{{plural(count[d], "event", "events") + " ", l.dim}}), l.between())
			last = d
		}
		if i == at {
			mine = len(out)
		}
		out = append(out, t.line(l, e, w, i == at))
	}
	if to == len(list) && t.data.Cut {
		out = append(out, "", l.dim.Render("Older entries are still in the log of the workspace, but not listed here."))
	}
	if t.top = window(t.top, mine, len(out), room); from == 0 && mine <= 2 {
		t.top = 0 // with the name of the first day
	}
	return out[t.top:]
}

func (t *timeline) line(l look, e app.Event, w int, chosen bool) string {
	left := []span{{e.At.Local().Format("15:04") + "  ", l.dim}}
	kind := l.event(e.Kind)
	kind.text += spaces(max(1, 10-cellWidth(kind.text)))
	left = append(left, kind, span{e.Text, l.plain})
	right := []span{{e.Ref + spaces(6-cellWidth(e.Ref)), l.dim}}
	if w >= 70 {
		by := strings.TrimPrefix(e.By, "the ")
		right = append([]span{{by + spaces(8-cellWidth(by)), l.dim}}, right...)
	}
	return l.accent.Render(over) + strings.TrimPrefix(l.row(w, chosen, left, right), l.plain.Render(" "))
}
