package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// graphScreen shows how the things in the case are connected: as a map with a
// column for each kind of thing, as a list, and as the way from one to another.
type graphScreen struct {
	data   *app.Graph
	err    string
	path   bool
	chosen string
	list   bool // as a tree, also where there is room for the map
	top    int
	filter filter
	opened map[string]bool // groups that show what is in them
	way    way
}

var graphViews = []string{"Map", "Path"}

func (m *Model) showGraph() tea.Cmd {
	g := &graphScreen{opened: map[string]bool{}}
	t, p, _ := m.work.about()
	for _, kind := range []string{"host ", "domain "} {
		if g.chosen = kind + t.Name; p.Number != 0 {
			g.chosen = "service " + p.Host + " " + p.Name()
		}
		if t.Kind == app.HostTarget {
			break
		}
	}
	m.screen = g
	return g.refresh(m)
}

func (g *graphScreen) refresh(m *Model) tea.Cmd {
	return task(m, m.work.ws.Graph, func(_ *Model, d *app.Graph, err error) tea.Cmd {
		if g.err = ""; err != nil {
			g.err = sentence(err.Error())
			return nil
		}
		first := g.data == nil
		if g.data = d; first {
			g.reveal()
		}
		return nil
	})
}

func (g *graphScreen) typing() bool { return g.filter.on }

// node is something that is drawn: an item, or a group of items that say little.
type node struct {
	app.GraphItem
	group int // how many items it stands for, or 0
}

// shown is the part of the graph that is drawn.
type shown struct {
	nodes []node
	links []app.GraphLink
	at    map[string]int             // where each node is
	leads map[string][]app.GraphLink // to things further right, in the order of the nodes
}

func (s shown) node(id string) (node, bool) {
	i, ok := s.at[id]
	if !ok {
		return node{}, false
	}
	return s.nodes[i], true
}

// indexed makes a large graph quick to draw.
func (s shown) indexed() shown {
	s.at, s.leads = map[string]int{}, map[string][]app.GraphLink{}
	for i, n := range s.nodes {
		s.at[n.ID] = i
	}
	for _, l := range s.links {
		from, ok1 := s.node(l.From)
		to, ok2 := s.node(l.To)
		if ok1 && ok2 && to.Column > from.Column {
			s.leads[l.From] = append(s.leads[l.From], l)
		}
	}
	for _, list := range s.leads {
		slices.SortStableFunc(list, func(a, b app.GraphLink) int { return s.at[a.To] - s.at[b.To] })
	}
	return s
}

const (
	fewPorts = 4 // more ports without a finding are drawn as one
	fewHosts = 3
)

// visible applies the filter, or puts what says little in groups.
func (g *graphScreen) visible() shown {
	var s shown
	if g.data == nil {
		return s
	}
	if g.filter.text() != "" {
		keep := g.around()
		for _, i := range g.data.Items {
			if keep[i.ID] {
				s.nodes = append(s.nodes, node{GraphItem: i})
			}
		}
		s.links = g.data.Links
		return s.indexed()
	}
	into := g.groups()
	made := map[string]int{}
	for _, i := range g.data.Items {
		id := into[i.ID]
		if id == "" {
			s.nodes = append(s.nodes, node{GraphItem: i})
			continue
		}
		at, ok := made[id]
		if !ok {
			at = len(s.nodes)
			made[id] = at
			x := app.GraphItem{ID: id, Column: i.Column, State: i.State, Sub: "enter shows them"}
			if i.Column == 2 {
				x.Target = i.Target
			}
			s.nodes = append(s.nodes, node{GraphItem: x})
		}
		s.nodes[at].group++
		n := s.nodes[at].group
		s.nodes[at].Title = plural(n, "quiet host", "quiet hosts")
		if i.Column == 2 {
			s.nodes[at].Title = plural(n, "more port", "more ports")
		}
	}
	seen := map[[2]string]bool{}
	for _, l := range g.data.Links {
		if id := into[l.To]; id != "" {
			l.To = id
		}
		if id := into[l.From]; id != "" {
			l.From = id
		}
		if way := [2]string{l.From, l.To}; !seen[way] {
			seen[way] = true
			s.links = append(s.links, l)
		}
	}
	return s.indexed()
}

// groups says which items are drawn as one, and under which name: hosts that
// nothing is known about, and ports without a finding on a host with many.
func (g *graphScreen) groups() map[string]string {
	linked := map[string]bool{}
	loud := map[string]bool{} // has a finding
	for _, l := range g.data.Links {
		linked[l.From], linked[l.To] = true, true
		if strings.HasPrefix(l.To, "finding ") {
			loud[l.From] = true
		}
	}
	in := map[string][]string{}
	for _, i := range g.data.Items {
		switch {
		case i.Pinned || i.State == app.Excluded && i.Column < 2:
		case i.Column == 1 && !linked[i.ID]:
			in["group hosts"] = append(in["group hosts"], i.ID)
		case i.Column == 2 && !loud[i.ID] && !i.New:
			in["group ports "+i.Target] = append(in["group ports "+i.Target], i.ID)
		}
	}
	out := map[string]string{}
	for id, items := range in {
		most := fewPorts
		if id == "group hosts" {
			most = fewHosts
		}
		if g.opened[id] || len(items) <= most {
			continue
		}
		if id != "group hosts" {
			items = items[most-1:]
		}
		for _, i := range items {
			out[i] = id
		}
	}
	return out
}

// around is what matches the filter, with everything left and right of it that
// it is connected to.
func (g *graphScreen) around() map[string]bool {
	keep, ways := map[string]bool{}, [2]map[string][]string{{}, {}} // to the left and to the right
	for _, l := range g.data.Links {
		ways[0][l.To] = append(ways[0][l.To], l.From)
		ways[1][l.From] = append(ways[1][l.From], l.To)
	}
	for side := range ways {
		seen := map[string]bool{}
		var next []string
		for _, i := range g.data.Items {
			if g.filter.match(i.Title, i.Sub, i.Target, i.State) {
				seen[i.ID] = true
				next = append(next, i.ID)
			}
		}
		for len(next) > 0 {
			id := next[0]
			next, keep[id] = next[1:], true
			for _, to := range ways[side][id] {
				if !seen[to] {
					seen[to] = true
					next = append(next, to)
				}
			}
		}
	}
	return keep
}

// spot is where a node is drawn: a row of the map.
type spot struct {
	id    string
	depth int  // in the list
	again bool // in the list: it was already shown further up
}

// arrange gives every node a row. What a node leads to comes beside and below
// it, so most lines are short. Pinned things come first.
func (s shown) arrange() (order []spot, row map[string]int, rows int) {
	row = map[string]int{}
	pinned := map[string]bool{}
	var isPinned func(id string) bool
	isPinned = func(id string) bool {
		if done, ok := pinned[id]; ok {
			return done
		}
		n, _ := s.node(id)
		pinned[id] = n.Pinned
		for _, l := range s.leads[id] {
			if isPinned(l.To) {
				pinned[id] = true
			}
		}
		return pinned[id]
	}
	first := func(a, b string) int {
		if x, y := isPinned(a), isPinned(b); x != y {
			if x {
				return -1
			}
			return 1
		}
		return 0
	}
	var place func(id string, at, depth int) int
	place = func(id string, at, depth int) int {
		if _, ok := row[id]; ok {
			order = append(order, spot{id, depth, true})
			return at
		}
		row[id] = at
		order = append(order, spot{id, depth, false})
		next := slices.Clone(s.leads[id])
		slices.SortStableFunc(next, func(a, b app.GraphLink) int { return first(a.To, b.To) })
		below := at
		for _, l := range next {
			below = place(l.To, below, depth+1)
		}
		return max(below, at+1)
	}
	hasLeft := map[string]bool{}
	for _, n := range s.nodes {
		for _, l := range s.leads[n.ID] {
			hasLeft[l.To] = true
		}
	}
	roots := []string{}
	for _, n := range s.nodes {
		if !hasLeft[n.ID] {
			roots = append(roots, n.ID)
		}
	}
	slices.SortStableFunc(roots, first)
	for _, id := range roots {
		rows = place(id, rows, 0)
	}
	return order, row, rows
}

func (g *graphScreen) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if g.filter.on {
		g.filter.key(k)
		g.settle(g.visible())
		return nil
	}
	switch k.String() {
	case "tab", "shift+tab":
		if g.path = !g.path; g.path && g.data != nil {
			g.way.start(g)
		}
		return nil
	}
	if g.path {
		return g.way.key(m, g, k)
	}
	switch k.String() {
	case "esc":
		if g.filter.text() != "" {
			g.filter.clear()
			g.reveal()
		} else {
			m.screen = m.work
		}
		return nil
	case "f", "/":
		g.filter.start(m.look)
		return nil
	case "l":
		g.list, g.top = !g.list, 0
		return nil
	}
	s := g.visible()
	if len(s.nodes) == 0 {
		return nil
	}
	g.settle(s)
	n, _ := s.node(g.chosen)
	switch k.String() {
	case "enter":
		if n.group > 0 {
			into := g.groups()
			g.chosen = g.data.Items[slices.IndexFunc(g.data.Items, func(i app.GraphItem) bool { return into[i.ID] == n.ID })].ID
			g.opened[n.ID] = true
			return nil
		}
		return m.openItem(n.GraphItem)
	case "p":
		if n.group > 0 {
			return m.say("Press enter to see what is in here, then pin one.")
		}
		ws := m.work.ws
		return do(m, func(ctx context.Context) error { return ws.PinItem(ctx, n.ID, !n.Pinned) }, g.refresh)
	}
	order, row, _ := s.arrange()
	if g.asList(m.w) {
		order = slices.DeleteFunc(order, func(p spot) bool { return p.again })
		at := slices.IndexFunc(order, func(p spot) bool { return p.id == g.chosen })
		if at, ok := move(k, at, len(order)); ok {
			g.chosen = order[at].id
		}
		return nil
	}
	g.step(k, s, n, row)
	return nil
}

// step moves in the map: up and down in a column, left and right along a line.
func (g *graphScreen) step(k tea.KeyPressMsg, s shown, n node, row map[string]int) {
	side := 0
	switch k.String() {
	case "left":
		side = -1
	case "right":
		side = 1
	default:
		var column []string
		for _, x := range s.nodes {
			if x.Column == n.Column {
				column = append(column, x.ID)
			}
		}
		slices.SortFunc(column, func(a, b string) int { return row[a] - row[b] })
		if at, ok := move(k, slices.Index(column, n.ID), len(column)); ok {
			g.chosen = column[at]
		}
		return
	}
	near := func(ids []string) bool {
		if len(ids) == 0 {
			return false
		}
		g.chosen = slices.MinFunc(ids, func(a, b string) int { return abs(row[a]-row[n.ID]) - abs(row[b]-row[n.ID]) })
		return true
	}
	var linked []string
	for _, l := range s.links {
		if _, ok := s.node(l.To); ok && side > 0 && l.From == n.ID {
			linked = append(linked, l.To)
		}
		if _, ok := s.node(l.From); ok && side < 0 && l.To == n.ID {
			linked = append(linked, l.From)
		}
	}
	linked = slices.DeleteFunc(linked, func(id string) bool { x, _ := s.node(id); return x.Column == n.Column })
	if near(linked) {
		return
	}
	for c := n.Column + side; c >= 0 && c < len(app.GraphColumns); c += side {
		var column []string
		for _, x := range s.nodes {
			if x.Column == c {
				column = append(column, x.ID)
			}
		}
		if near(column) {
			return
		}
	}
}

func abs(n int) int { return max(n, -n) }

// reveal opens the group that the chosen item is in.
func (g *graphScreen) reveal() {
	if id := g.groups()[g.chosen]; id != "" {
		g.opened[id] = true
	}
}

// settle keeps something chosen that is on the screen.
func (g *graphScreen) settle(s shown) {
	if _, ok := s.node(g.chosen); !ok && len(s.nodes) > 0 {
		g.chosen = s.nodes[0].ID
		if order, _, _ := s.arrange(); len(order) > 0 {
			g.chosen = order[0].id
		}
	}
}

// openItem goes to the screen that says more about something in the graph.
func (m *Model) openItem(i app.GraphItem) tea.Cmd {
	if i.Finding != 0 {
		m.screen = &findings{chosen: i.Finding}
		return nil
	}
	w := m.work
	w.left, w.inCentre = "target "+i.Target, i.Port.Number != 0
	if w.inCentre {
		w.row[w.left] = i.Port.Name()
	}
	m.screen = w
	return w.excerpt(m)
}

func (g *graphScreen) explain(m *Model) explanation {
	if g.path {
		return explainPath
	}
	return explainGraph
}
