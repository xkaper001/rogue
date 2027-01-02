package ui

import (
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const (
	mapWidth = 92 // below this four columns do not fit
	mapGap   = 6  // between two columns
	foot     = 7  // lines for what is chosen
)

// asList reports whether the map is drawn as a tree.
func (g *graphScreen) asList(w int) bool { return g.list || w < mapWidth }

func (g *graphScreen) draw(m *Model, w, h int) []string {
	l := m.look
	at, right := 0, ""
	s := g.visible()
	if g.path {
		if at = 1; w >= threePanes {
			right = "Excluded assets are never part of a path"
		}
	} else if g.data != nil {
		n := 0
		for _, x := range s.nodes {
			n += max(1, x.group)
		}
		right = itoa(n) + " of " + plural(len(g.data.Items), "item", "items")
		if w >= twoPanes && g.filter.text() == "" {
			right = "Everything  " + right
		}
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Graph", graphViews, at, right)...)
	body := h - len(rows) - 2
	var keys []hint
	switch {
	case g.err != "":
		rows = append(rows, inset(block(append([]string{""}, wrap(g.err, w-4, l.danger)...), w-4, body), 2)...)
	case g.data == nil:
		rows = append(rows, inset(block([]string{"", l.dim.Render("Reading…")}, w-4, body), 2)...)
	case g.path:
		rows = append(rows, inset(block(g.way.draw(m, g, w-4, body), w-4, body), 2)...)
		keys = g.way.keys()
	default:
		g.settle(s)
		rows = append(rows, inset(block(g.drawMap(m, s, w-2, body), w-2, body), 1)...)
		does := "as a list"
		if g.list {
			does = "as a map"
		}
		keys = []hint{{"↑↓←→", "move"}, {"enter", "open"}, {"tab", "path"}, {"f", "filter"}, {"p", "pin"}, {"l", does}}
		if w < mapWidth {
			keys = keys[:5]
			keys[0] = hint{"↑↓", "move"}
		}
	}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (g *graphScreen) drawMap(m *Model, s shown, w, h int) []string {
	l := m.look
	var out []string
	if g.filter.on || g.filter.text() != "" {
		out = append(out, "", " "+g.filter.draw(l, w-2, ""))
	}
	if len(s.nodes) == 0 {
		title, help := "Nothing to draw yet", "Add a host or a name to the scope, or run a scan. What Rogue sees appears here."
		if g.filter.text() != "" {
			title, help = "Nothing matches", "Press esc to clear the filter."
		}
		return append(append(out, "", l.bold.Render(title)), l.help(help, w)...)
	}
	size := foot
	if h < 20 {
		size = 5
	}
	room := h - len(out) - size
	if g.asList(m.w) {
		out = append(out, block(g.drawTree(l, s, w, room), w, room)...)
	} else {
		out = append(out, block(g.drawColumns(l, s, w, room), w, room)...)
	}
	return append(out, g.drawChosen(m, s, w, size)...)
}

// scopeMark is the sign for what the scope says. It never depends on colour.
func (l look) scopeMark(state string) span {
	switch state {
	case app.InScope:
		return span{"●", l.good}
	case app.Excluded:
		return span{"×", l.dim}
	}
	return span{"◌", l.attention}
}

func (l look) node(n node) (title, sub []span) {
	first := l.plain
	if n.State == app.Excluded {
		first = l.dim
	}
	title = []span{{n.Title, first}}
	if n.Pinned {
		title = append(title, span{" pinned", l.key.Bold(false)})
	}
	switch {
	case n.group > 0:
		sub = []span{{n.Sub, l.dim}}
	case n.Column < 2:
		mark := l.scopeMark(n.State)
		sub = []span{mark, {" " + n.State, mark.style}}
	case n.Column == 2:
		sub = []span{{n.Sub, l.dim}}
		if n.New {
			sub = append(sub, span{", new", l.attention})
		}
	default:
		st := l.info
		if n.ToReview {
			st = l.attention
		}
		sub = []span{{n.Sub, st}}
	}
	return title, sub
}

// The four ways a line can leave a cell.
const (
	toLeft = 1 << iota
	toRight
	toUp
	toDown
)

var lineRunes = map[int]string{
	toLeft | toRight: "─", toLeft: "─", toRight: "─", toUp | toDown: "│", toUp: "│", toDown: "│",
	toRight | toDown: "╭", toLeft | toDown: "╮", toRight | toUp: "╰", toLeft | toUp: "╯",
	toLeft | toRight | toDown: "┬", toLeft | toRight | toUp: "┴", toUp | toDown | toRight: "├", toUp | toDown | toLeft: "┤",
	toLeft | toRight | toUp | toDown: "┼",
}

type cell struct {
	ways int
	hot  bool // it belongs to a line of what is chosen
}

// canvas holds the lines between the boxes.
type canvas map[[2]int]cell

func (c canvas) add(x, y, ways int, hot bool) {
	was := c[[2]int{x, y}]
	c[[2]int{x, y}] = cell{was.ways | ways, was.hot || hot}
}

// line goes right to x=turn, up or down, and right again.
func (c canvas) line(x1, y1, turn, x2, y2 int, hot bool) {
	for x := x1; x < turn; x++ {
		c.add(x, y1, toLeft|toRight, hot)
	}
	switch {
	case y1 == y2:
		c.add(turn, y1, toLeft|toRight, hot)
	default:
		down, up := toDown, toUp
		if y2 < y1 {
			down, up = up, down
		}
		c.add(turn, y1, toLeft|down, hot)
		for y := min(y1, y2) + 1; y < max(y1, y2); y++ {
			c.add(turn, y, toUp|toDown, hot)
		}
		c.add(turn, y2, up|toRight, hot)
	}
	for x := turn + 1; x < x2; x++ {
		c.add(x, y2, toLeft|toRight, hot)
	}
}

func (c canvas) draw(l look, y, from, to int) string {
	var spans []span
	for x := from; x < to; x++ {
		at := c[[2]int{x, y}]
		s := span{lineRunes[at.ways], l.dim}
		if at.ways == 0 {
			s.text = " "
		}
		if at.hot {
			s.style = l.ring
		}
		spans = append(spans, s)
	}
	return paint(to-from, nil, spans...)
}

// drawColumns draws the map: a box for each thing, or one line where the window
// is low.
func (g *graphScreen) drawColumns(l look, s shown, w, h int) []string {
	_, row, rows := s.arrange()
	high, mid := 4, 1
	if h < 24 {
		high, mid = 1, 0
	}
	columns := len(app.GraphColumns)
	size := (w - (columns-1)*mapGap) / columns
	left := func(c int) int { return c * (size + mapGap) }
	taken := map[[2]int]string{}
	for _, n := range s.nodes {
		taken[[2]int{n.Column, row[n.ID]}] = n.ID
	}
	lines, near := canvas{}, map[string]bool{}
	for _, k := range s.links {
		a, ok1 := s.node(k.From)
		b, ok2 := s.node(k.To)
		if !ok1 || !ok2 || a.Column >= b.Column {
			continue
		}
		hot := k.From == g.chosen || k.To == g.chosen
		if hot {
			near[k.From], near[k.To] = true, true
		}
		free := true
		for c := a.Column + 1; c < b.Column; c++ {
			free = free && taken[[2]int{c, row[b.ID]}] == ""
		}
		if free { // else it is only named below the map
			x := left(a.Column) + size
			lines.line(x, row[a.ID]*high+mid, x+2, left(b.Column), row[b.ID]*high+mid, hot)
		}
	}
	var head []span
	for i, c := range app.GraphColumns {
		head = append(head, span{" " + caps(c) + spaces(size+mapGap-1-cellWidth(c)), l.dim})
		if i == columns-1 {
			head[i].text = " " + caps(c)
		}
	}
	out := []string{"", paint(w, nil, head...)}
	if h > 24 {
		out = append(out, "")
	}
	room := max(1, (h-len(out))/high)
	g.top = window(g.top, row[g.chosen], rows, room)
	for y := g.top * high; y < min(rows, g.top+room)*high; y++ {
		var b strings.Builder
		for c := range columns {
			if id := taken[[2]int{c, y / high}]; id != "" {
				n, _ := s.node(id)
				b.WriteString(l.box(n, size, y%high, high, id == g.chosen, near[id]))
			} else {
				b.WriteString(lines.draw(l, y, left(c), left(c)+size))
			}
			if c < columns-1 {
				b.WriteString(lines.draw(l, y, left(c)+size, left(c+1)))
			}
		}
		out = append(out, paintTo(b.String(), w))
	}
	if more := rows - g.top - room; more > 0 && len(out) < h {
		out = append(out, l.dim.Render(" ↓ "+plural(more, "more row", "more rows")))
	}
	return out
}

func paintTo(s string, w int) string { return s + spaces(w-cellWidth(s)) }

// box draws one line of something in the map.
func (l look) box(n node, w, part, high int, chosen, near bool) string {
	title, sub := l.node(n)
	if high == 1 {
		text := append(append(title, span{" ", l.dim}), sub...)
		if n.Column < 2 && n.group == 0 {
			text = append([]span{sub[0], {" ", l.dim}}, title...)
		}
		return l.row(w, chosen, text, nil)
	}
	edge, side, top := l.dim, "│", "─"
	switch {
	case chosen, near:
		edge = l.ring
	case n.Column < 2 && n.State != app.InScope && n.group == 0:
		if side, top = "┆", "╌"; n.State != app.Excluded {
			edge = l.attention
		}
	}
	in := title
	switch part {
	case 0:
		return edge.Render("╭" + strings.Repeat(top, w-2) + "╮")
	case high - 1:
		return edge.Render("╰" + strings.Repeat(top, w-2) + "╯")
	case 2:
		in = sub
	}
	if chosen && part == 1 {
		// The mark takes the place of the edge, so that the stamp moves no text.
		return l.key.Render("›") + paint(w-2, nil, l.stampName(append([]span{{" ", l.plain}}, in...), w-2)...) + edge.Render(side)
	}
	return edge.Render(side) + paint(w-2, nil, append([]span{{" ", l.plain}}, in...)...) + edge.Render(side)
}

// drawTree draws the same as a list, with what a thing leads to below it.
func (g *graphScreen) drawTree(l look, s shown, w, h int) []string {
	order, _, _ := s.arrange()
	mine := 0
	var out []string
	for _, p := range order {
		n, _ := s.node(p.id)
		title, sub := l.node(n)
		in := "  "
		if p.depth > 0 {
			in = strings.Repeat("   ", p.depth-1) + " └ "
		}
		left := append([]span{{in, l.dim}}, title...)
		if p.again {
			sub = []span{{"see above", l.dim}}
		}
		chosen := p.id == g.chosen && !p.again
		if chosen {
			mine = len(out)
		}
		if n.Column < 2 || p.again {
			out = append(out, l.row(w, chosen, left, sub))
		} else {
			out = append(out, l.row(w, chosen, append(append(left, span{"  ", l.dim}), sub...), nil))
		}
	}
	h--
	g.top = window(g.top, mine, len(out), h)
	return append([]string{""}, out[g.top:]...)
}

// drawChosen says more about what is chosen, below the map.
func (g *graphScreen) drawChosen(m *Model, s shown, w, h int) []string {
	l := m.look
	n, _ := s.node(g.chosen)
	head := []span{{" " + n.Title, l.bold}}
	if n.Column == 2 && n.Target != "" {
		head = append(head, span{" on " + n.Target, l.dim})
	}
	if n.Column == 3 {
		head = append(head, span{" " + n.Sub, l.plain}, span{" on " + n.Target, l.dim})
	}
	legend := []span{{"●", l.good}, {" in scope  ", l.dim}, {"◌", l.attention}, {" needs review  ", l.dim}, {"× excluded ", l.dim}}
	if w < mapWidth {
		legend = nil
	}
	out := []string{l.rule(w), ends(w, nil, head, legend)}
	var facts []span
	fact := func(name, text string, st lipgloss.Style) {
		if text != "" {
			facts = append(facts, span{" " + low(name) + " ", l.dim}, span{text + "  ", st})
		}
	}
	switch {
	case n.group > 0:
		fact("Nothing more is known about", "them", l.plain)
	case n.Column < 2:
		fact("Scope", n.State, l.scopeMark(n.State).style)
	case n.Column == 2:
		fact("Answers", n.Sub, l.plain)
		fact("State", n.Port.State, l.plain)
		if !n.Port.SeenAt.IsZero() {
			fact("Seen", dayAndTime(n.Port.SeenAt, m.opts.Now()), l.plain)
		}
	case n.ToReview:
		fact("State", "needs your review", l.attention)
	default:
		fact("State", n.State, l.good)
	}
	if n.group == 0 && n.Column >= 2 {
		if n.Evidence == "" {
			fact("Evidence", "none saved", l.attention)
		} else {
			fact("Evidence", n.Evidence, l.plain)
		}
	}
	out = append(out, paint(w, nil, facts...))
	var with []string
	for _, k := range g.data.Links {
		switch g.chosen {
		case k.From:
			with = append(with, k.Words+" "+g.data.Item(k.To).Title)
		case k.To:
			with = append(with, k.Back+" "+g.data.Item(k.From).Title)
		}
	}
	text := "Connected to nothing else."
	if len(with) > 0 {
		text = sentence(strings.Join(with, ", ") + ".")
	}
	for _, r := range wrap(text, w-2, l.dim) {
		out = append(out, " "+r)
	}
	if len(out) > h {
		out = append(out[:h-1], l.dim.Render(" …"))
	}
	return block(out, w, h)
}
