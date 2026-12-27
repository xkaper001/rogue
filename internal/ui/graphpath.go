package ui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// way is the Path tab: how one thing leads to another.
type way struct {
	from, to string
	step     int
	scroll   int
}

// start chooses both ends, if nobody did: what is chosen in the map, and the
// thing furthest left that leads there.
func (w *way) start(g *graphScreen) {
	ends := g.ends()
	if !slices.Contains(ends, w.from) {
		w.from = ""
	}
	if !slices.Contains(ends, w.to) {
		w.to = ""
	}
	if slices.Contains(ends, g.chosen) && g.chosen != w.from {
		w.to = g.chosen
	}
	if w.to == "" && len(ends) > 0 {
		w.to = ends[len(ends)-1]
	}
	if _, ok := g.data.Route(w.from, w.to); !ok {
		for _, id := range ends {
			if _, ok := g.data.Route(id, w.to); ok {
				w.from = id
				break
			}
		}
	}
	w.step, w.scroll = 0, 0
}

// ends lists what a path can start or end with.
func (g *graphScreen) ends() (out []string) {
	if g.data != nil {
		for _, i := range g.data.Items {
			if i.State != app.Excluded {
				out = append(out, i.ID)
			}
		}
	}
	return out
}

func (w *way) keys() []hint {
	return []hint{{"←→", "step"}, {"enter", "open"}, {"e", "evidence"}, {"+", "add to the report"}, {"f", "from"}, {"t", "to"}, {"tab", "map"}}
}

func (w *way) key(m *Model, g *graphScreen, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		m.screen = m.work
		return nil
	case "f":
		return g.pick(m, "From where?", &w.from)
	case "t":
		return g.pick(m, "To where?", &w.to)
	}
	if g.data == nil {
		return nil
	}
	r, ok := g.data.Route(w.from, w.to)
	if !ok {
		return nil
	}
	w.step = min(w.step, len(r.Steps)-1)
	switch k.String() {
	case "left":
		w.step = max(0, w.step-1)
	case "right":
		w.step = min(len(r.Steps)-1, w.step+1)
	case "+":
		return m.addPath(r)
	case "enter":
		return m.openItem(r.Items[w.step+1])
	case "e":
		if n := evidenceNumber(r.Steps[w.step].Evidence); n != 0 {
			return m.showEvidence(n)
		}
		return m.say("Step " + itoa(w.step+1) + " has no saved evidence.")
	default:
		w.scroll = max(0, scrollBy(k, w.scroll))
	}
	return nil
}

func (g *graphScreen) pick(m *Model, title string, into *string) tea.Cmd {
	m.push(&pick{title: title, field: newField(m.look, "", "part of a name, a port or a finding"), items: func() (out []hit) {
		for _, id := range g.ends() {
			i := g.data.Item(id)
			label := i.Title
			switch i.Column {
			case 2:
				label += " " + i.Sub
			case 3:
				label += " " + i.Sub
			}
			about := i.Target
			if i.Column < 2 {
				about = i.State
			}
			out = append(out, hit{label: label, kind: about, then: func(*Model) tea.Cmd {
				*into, g.way.step, g.way.scroll = id, 0, 0
				return nil
			}})
		}
		return out
	}})
	return nil
}

// pick chooses one of many things by typing a part of its name.
type pick struct {
	title string
	field *field
	items func() []hit
	at    int
	top   int
}

func (p *pick) typing() bool { return true }
func (p *pick) width() int   { return 80 }

func (p *pick) paste(_ *Model, s string) tea.Cmd { p.field.paste(s); return nil }

func (p *pick) found() (out []hit) {
	words := strings.Fields(strings.ToLower(p.field.value()))
	for _, h := range p.items() {
		all := strings.ToLower(h.label + " " + h.kind)
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(all, w) }) {
			out = append(out, h)
		}
	}
	return out
}

func (p *pick) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	found := p.found()
	switch k.String() {
	case "esc":
		m.pop()
	case "up", "down", "pgup", "pgdown":
		p.at, _ = move(k, p.at, len(found))
	case "enter":
		if p.at < len(found) {
			m.pop()
			return found[p.at].then(m)
		}
	default:
		p.at, p.top = 0, 0
		p.field.key(k)
	}
	return nil
}

func (p *pick) draw(m *Model, w int) []string {
	l, found := m.look, p.found()
	p.at = max(0, min(p.at, len(found)-1))
	out := append([]string{l.bold.Render(p.title)}, p.field.box(l, w, true)...)
	room := max(3, min(12, m.h-14))
	p.top = window(p.top, p.at, len(found), room)
	for i := p.top; i < min(len(found), p.top+room); i++ {
		out = append(out, l.row(w, i == p.at, []span{{found[i].label, l.plain}}, []span{{found[i].kind, l.dim}}))
	}
	if len(found) == 0 {
		out = append(out, l.dim.Render("Nothing matches."))
	}
	return append(out, l.rule(w), l.hints(w, []hint{{"enter", "choose"}, {"↑↓", "move"}}, []hint{{"esc", "close"}}))
}

func (w *way) draw(m *Model, g *graphScreen, width, h int) []string {
	l := m.look
	name := func(id string) string {
		i := g.data.Item(id)
		if i.Column > 1 {
			return i.Title + " " + i.Sub
		}
		return i.Title
	}
	half := (width - 3) / 2
	out := []string{"", paint(width, nil, span{"From" + spaces(half+3-4), l.dim}, span{"To", l.dim})}
	a, b := framed(paint(half-4, nil, span{name(w.from), l.plain}), l.dim.GetForeground()), framed(paint(half-4, nil, span{name(w.to), l.plain}), l.dim.GetForeground())
	for i := range a {
		out = append(out, a[i]+"   "+b[i])
	}
	r, ok := g.data.Route(w.from, w.to)
	if !ok {
		out = append(out, "", l.bold.Render("No path"))
		text := "The case shows no way from one to the other in eight steps or less. Press f or t to choose something else."
		if len(g.data.Links) == 0 {
			text = "Nothing in the case is connected yet. A scan or a DNS lookup shows the first links."
		}
		return append(out, wrap(text, width, l.dim)...)
	}
	w.step = min(w.step, len(r.Steps)-1)
	body := append(w.chain(l, r, width), "", l.bold.Render("What this shows"))
	body = append(body, wrap(r.Shows, width, l.plain)...)
	body = append(body, "")
	cols := []column{{5}, {0}, {24}, {10}}
	if width < mapWidth {
		cols = []column{{3}, {0}, {0}, {9}}
	}
	line := func(chosen bool, texts ...span) {
		if len(cols) == 4 && cols[2].width == 0 {
			texts[2].text = "" // no room to say how
			body = append(body, l.row(width, chosen, []span{texts[0], {"  ", l.dim}, texts[1]}, []span{texts[3]}))
			return
		}
		body = append(body, l.row(width, chosen, cells(width-6, cols, texts...), nil))
	}
	line(false, span{"Step", l.dim}, span{"Link", l.dim}, span{"How we know", l.dim}, span{"Evidence", l.dim})
	for i, s := range r.Steps {
		saved := span{s.Evidence, l.plain}
		if s.Evidence == "" {
			saved = span{"none", l.attention}
		}
		line(i == w.step, span{itoa(i + 1), l.dim}, span{s.Words, l.plain}, span{s.How, l.dim}, saved)
	}
	st := l.dim
	if !r.Whole() {
		st = l.attention
	}
	body = append(append(body, ""), wrap(strings.Join(r.Notes, " "), width, st)...)
	room := max(1, h-len(out))
	w.scroll = max(0, min(w.scroll, len(body)-room))
	more := len(body) - w.scroll - room
	body = block(body[w.scroll:], width, room)
	if more > 0 {
		body[room-1] = l.dim.Render("↓ " + itoa(more+1) + " more lines")
	}
	return append(out, body...)
}

// chain draws the things on the way beside each other, or below each other
// where there is no room.
func (w *way) chain(l look, r app.Route, width int) []string {
	const gap = 20
	size := (width - gap*len(r.Steps)) / len(r.Items)
	view := func(i int) node { return node{GraphItem: r.Items[i]} }
	if size < 18 {
		out := []string{""}
		for i := range r.Items {
			title, sub := l.node(view(i))
			out = append(out, l.row(width, i == w.step+1, append(append(title, span{"  ", l.dim}), sub...), nil))
			if i < len(r.Steps) {
				s := r.Steps[i]
				out = append(out, paint(width, nil, span{"    ↓ " + s.Link + "  ", l.ring}, span{s.Evidence, l.dim}))
			}
		}
		return out
	}
	out := make([]string, 5)
	for part := range 4 {
		for i := range r.Items {
			out[part+1] += l.box(view(i), size, part, 4, i == w.step+1, i == w.step)
			if i == len(r.Steps) {
				continue
			}
			st, text := l.dim, ""
			if i == w.step {
				st = l.ring
			}
			switch part {
			case 0:
				text, st = centred(r.Steps[i].Link, gap), l.plain
			case 1:
				text = strings.Repeat("─", gap-1) + "▸"
			case 2:
				if text = r.Steps[i].Evidence; text == "" {
					text, st = "no evidence", l.attention
				} else {
					st = l.dim
				}
				text = centred(text, gap)
			}
			out[part+1] += paint(gap, nil, span{text, st})
		}
	}
	return out
}

func centred(s string, w int) string {
	left := max(0, (w-cellWidth(s))/2)
	return spaces(left) + s
}
