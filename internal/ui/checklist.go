package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// checklist shows what is still to check on one target.
type checklist struct {
	target  string
	view    int
	data    *app.Checklist
	err     string
	chosen  string
	top     int
	details bool
	scroll  int
}

// showChecklist opens the list of the chosen target, or of the first one.
func (m *Model) showChecklist() tea.Cmd {
	c := &checklist{}
	list := m.work.snap.Checkable()
	now, _, _ := m.work.about()
	at := max(0, slices.IndexFunc(list, func(t app.Target) bool { return t.Name == now.Name }))
	if len(list) > 0 {
		c.use(list[at])
	}
	m.screen = c
	return c.refresh(m)
}

func (c *checklist) use(t app.Target) {
	*c = checklist{target: t.Name}
	if t.Kind == app.NameTarget {
		c.view = 1
	}
}

func (c *checklist) refresh(m *Model) tea.Cmd {
	target := c.target
	if target == "" {
		return nil
	}
	return task(m, func(ctx context.Context) (*app.Checklist, error) { return m.work.ws.Checklist(ctx, target) }, func(_ *Model, d *app.Checklist, err error) tea.Cmd {
		if c.target != target {
			return nil
		}
		if c.err = ""; err != nil {
			c.err = sentence(err.Error())
			return nil
		}
		c.data = d
		return nil
	})
}

func (c *checklist) typing() bool { return false }

func (c *checklist) items() (out []app.CheckItem) {
	if c.data != nil {
		for _, g := range c.data.Lists[c.view] {
			out = append(out, g.Items...)
		}
	}
	return out
}

func (c *checklist) at(list []app.CheckItem) int {
	return max(0, slices.IndexFunc(list, func(i app.CheckItem) bool { return i.ID == c.chosen }))
}

func (c *checklist) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		if c.details {
			c.details = false
		} else {
			m.screen = m.work
		}
		return nil
	case "tab", "shift+tab":
		c.view, c.top, c.scroll = (c.view+1)%len(app.Checklists), 0, 0
		return nil
	case "t":
		return c.chooseTarget(m)
	case "l":
		return m.openLessons()
	}
	list := c.items()
	if len(list) == 0 {
		return nil
	}
	i := list[c.at(list)]
	switch k.String() {
	case "space":
		if i.Done && i.By != "you" {
			return m.say("Rogue ticked this from " + i.Proof + ".")
		}
		return c.decide(m, i, false)
	case "s":
		return c.decide(m, i, true)
	case "enter":
		if m.w < twoPanes && !c.details {
			c.chosen, c.details = i.ID, true
			return nil
		}
		return c.open(m, i)
	case "pgdown":
		c.scroll += 5
		return nil
	case "pgup":
		c.scroll -= 5
		return nil
	}
	if c.details {
		c.scroll = max(0, scrollBy(k, c.scroll))
		return nil
	}
	if at, ok := move(k, c.at(list), len(list)); ok {
		c.chosen, c.scroll = list[at].ID, 0
	}
	return nil
}

// decide ticks or skips an item, or takes that back.
func (c *checklist) decide(m *Model, i app.CheckItem, skip bool) tea.Cmd {
	ws, target := m.work.ws, c.target
	if i.Reason != "" && i.Skipped == skip {
		return m.change(func(ctx context.Context) error { return ws.UntickItem(ctx, target, i.ID) }, func(m *Model) tea.Cmd {
			return m.say("Taken back.")
		})
	}
	p := &prompt{title: "How did you check this?", help: "It is saved with your tick, so that others can follow it.", does: "tick", size: 80,
		field: newField(m.look, "", "I compared the certificate by hand")}
	if skip {
		p.title, p.does = "Why do you skip this?", "skip"
		p.field = newField(m.look, "", "Not allowed by the client")
	}
	p.use = func(m *Model, why string) tea.Cmd {
		if strings.TrimSpace(why) == "" {
			p.err = "Say why. Without a reason nobody can follow it later."
			return nil
		}
		m.pop()
		return m.change(func(ctx context.Context) error { return ws.TickItem(ctx, target, i.ID, skip, why) }, nil)
	}
	m.push(p)
	return nil
}

func (c *checklist) chooseTarget(m *Model) tea.Cmd {
	var items []menuItem
	for _, t := range m.work.snap.Checkable() {
		items = append(items, menuItem{t.Name, t.State, func(m *Model) tea.Cmd {
			c.use(t)
			return c.refresh(m)
		}})
	}
	if len(items) == 0 {
		return m.say("There is no single target yet. A scan of the range finds some.")
	}
	m.push(&menu{title: "Checklist of which target?", items: items, since: m.opts.Now()})
	return nil
}

// goal is where enter leads for an item: its proof, or what is still to do.
func (c *checklist) goal(m *Model, i app.CheckItem) (words string, open func() tea.Cmd) {
	if n := numberOf(i.Proof, "E-"); n != 0 {
		return "open " + i.Proof, func() tea.Cmd { return m.showEvidence(n) }
	}
	id := i.Proof
	if id == "" && len(i.Left) > 0 {
		id = i.Left[0]
	}
	if n := numberOf(id, "F-"); n != 0 {
		return "open " + id, func() tea.Cmd { m.screen = &findings{chosen: n}; return nil }
	}
	port, _, _ := strings.Cut(id, " ")
	for _, p := range m.work.snap.Ports {
		if p.Name() == port && (p.Host == c.target || c.view == 1) {
			return "go to " + itoa(p.Number), func() tea.Cmd {
				w := m.work
				w.left, w.inCentre = "target "+p.Host, true
				w.row[w.left] = p.Name()
				m.screen = w
				return w.excerpt(m)
			}
		}
	}
	return "", nil
}

func (c *checklist) open(m *Model, i app.CheckItem) tea.Cmd {
	if _, open := c.goal(m, i); open != nil {
		return open()
	}
	return nil
}

func numberOf(id, prefix string) int64 {
	if strings.HasPrefix(id, prefix) {
		return evidenceNumber("E-" + strings.TrimPrefix(id, prefix))
	}
	return 0
}

func (c *checklist) explain(m *Model) explanation {
	list := c.items()
	if len(list) == 0 {
		return explainChecklist
	}
	i := list[c.at(list)]
	next := "Press space once you have checked it, or s to skip it with a reason."
	if i.Done || i.Skipped {
		next = "Nothing is left to do here."
	}
	return explanation{title: i.Title, kind: "checklist", text: i.Means, matters: c.how(i), next: next}
}

// how says how an item gets ticked.
func (c *checklist) how(i app.CheckItem) string {
	if i.Tick == "" {
		return "Only you can tick this. No saved fact can prove it."
	}
	return "Rogue ticks this when " + i.Tick + ". You can also tick it yourself and say why."
}

func (c *checklist) draw(m *Model, w, h int) []string {
	l, list := m.look, c.items()
	done := 0
	for _, i := range list {
		if i.Done {
			done++
		}
	}
	right := itoa(done) + " of " + itoa(len(list))
	if w >= twoPanes {
		right = c.target + "  " + right + " done"
	} else {
		right = cut(app.Escape(c.target), 14, "…") + "  " + right
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Checklist", app.Checklists, c.view, right)...)
	body := h - len(rows) - 2
	size := 40
	if w >= threePanes {
		size = max(48, w*2/5)
	}
	rows = append(rows, l.split(w, body, size, c.details,
		func(w, h int) []string { return c.drawList(m, w, h) },
		func(w, h int) []string { return c.drawItem(m, list, w, h) })...)
	keys := []hint{{"↑↓", "move"}, {"space", "tick"}, {"s", "skip, with a reason"}, {"t", "change target"}, {"tab", "other list"}}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (l look) tickMark(i app.CheckItem) span {
	switch {
	case i.Skipped:
		return span{"– ", l.dim}
	case i.Done:
		return span{"✓ ", l.good}
	}
	return span{"○ ", l.dim}
}

func (c *checklist) drawList(m *Model, w, h int) []string {
	l := m.look
	switch {
	case c.err != "":
		return append([]string{""}, wrap(c.err, w, l.danger)...)
	case c.target == "":
		return append([]string{"", l.bold.Render("No target yet")}, wrap("Add a host or a name to the scope, or scan the range to find some. Each gets its own checklist.", w, l.dim)...)
	case c.data == nil:
		return []string{"", l.dim.Render("Reading…")}
	}
	list := c.items()
	chosen, mine := list[c.at(list)].ID, 0
	var out []string
	for _, g := range c.data.Lists[c.view] {
		done := 0
		for _, i := range g.Items {
			if i.Done {
				done++
			}
		}
		out = append(out, "", ends(w, nil, []span{{" " + caps(g.Title), l.plain}}, []span{{itoa(done) + " of " + itoa(len(g.Items)) + " ", l.dim}}))
		for _, i := range g.Items {
			if i.ID == chosen {
				mine = len(out)
			}
			right := i.Now
			if i.Done {
				right = i.Proof
			}
			if i.Reason != "" {
				right = i.Reason
				if i.Done {
					right = "you: " + right
				}
				if room := w - cellWidth(i.Title) - 10; cellWidth(right) > room {
					right = cut(app.Escape(right), max(4, room), "…")
				}
			}
			out = append(out, l.row(w, i.ID == chosen, []span{l.tickMark(i), {i.Title, l.plain}}, []span{{right, l.dim}}))
		}
	}
	if c.top = window(c.top, mine, len(out), h); mine <= 2 {
		c.top = 0
	}
	return out[c.top:]
}

func (c *checklist) drawItem(m *Model, list []app.CheckItem, w, h int) []string {
	if len(list) == 0 {
		return nil
	}
	l, i := m.look, list[c.at(list)]
	out := append(append([]string{""}, wrap(i.Title, w, l.bold)...), "")
	out = append(out, wrap(i.Means, w, l.plain)...)
	part := func(title, text string) {
		if text != "" {
			out = append(append(out, l.rule(w), l.label(title)), wrap(text, w, l.plain)...)
		}
	}
	switch {
	case i.Reason != "" && i.Skipped:
		part("Skipped by "+i.By, i.Reason)
	case i.Reason != "":
		part("Ticked by "+i.By, i.Reason)
	case i.Done:
		part("Ticked by "+i.By, "The case proves it: "+i.Proof+".")
	case len(i.Left) > 0:
		part("Still to do", strings.Join(i.Left, "\n"))
	}
	part("How it gets ticked", c.how(i))
	keys := []hint{}
	if words, open := c.goal(m, i); open != nil {
		keys = append(keys, hint{"enter", words})
	}
	if i.Reason != "" {
		keys = append(keys, hint{map[bool]string{true: "s", false: "space"}[i.Skipped], "take it back"})
	}
	room := max(1, h-2)
	c.scroll = max(0, min(c.scroll, len(out)-room))
	more := len(out) - c.scroll - room
	out = block(out[c.scroll:], w, room)
	if more > 0 {
		out[room-1] = l.dim.Render("↓ " + itoa(more) + " more, pgdn")
	}
	return append(out, l.rule(w), l.hints(w, keys, nil))
}
