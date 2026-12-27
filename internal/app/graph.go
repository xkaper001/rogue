package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/graph"
)

// GraphColumns are the kinds of thing in the graph, from left to right.
var GraphColumns = []string{"Domains", "Hosts", "Services", "Findings"}

var graphTypes = []string{graph.Domain, graph.Host, graph.Service, graph.Finding}

// GraphItem is one thing in the graph.
type GraphItem struct {
	ID         string
	Column     int
	Title, Sub string
	State      string // what the scope says about it, or for a finding how far it is
	Target     string // the host or name it is on
	Port       Port   // for a service
	Finding    int64
	Severity   string
	ToReview   bool // a finding that nobody confirmed
	New        bool
	Pinned     bool
	Evidence   string
}

// GraphLink is a line in the graph. It always goes from left to right, or
// between two things in one column.
type GraphLink struct {
	From, To string // IDs of items
	Words    string // what From does to To
	Back     string // the same, said from the other side
	How      string // how Rogue knows
	Evidence string // "" if none is saved
}

// Graph is how the things in a case are connected.
type Graph struct {
	Items   []GraphItem
	Links   []GraphLink
	allowed *graph.Graph // without anything excluded
	nodes   map[string]graph.Node
	at      map[string]int // where each item is
}

// Item finds an item, or returns an empty one.
func (g *Graph) Item(id string) GraphItem {
	if i, ok := g.at[id]; ok {
		return g.Items[i]
	}
	return GraphItem{}
}

// Graph makes the graph from the case. Like the timeline, it is not a part of
// the snapshot.
func (w *Workspace) Graph(ctx context.Context) (*Graph, error) {
	c := w.e.Case()
	s, err1 := w.Load(ctx)
	sc, err2 := w.scopeNow(ctx)
	links, err3 := w.e.Links(ctx, func(string) bool { return true })
	led, err4 := c.Led(ctx)
	pins, err5 := c.Pins(ctx)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return nil, err
	}
	g := &Graph{nodes: map[string]graph.Node{}, at: map[string]int{}}
	add := func(n graph.Node) string {
		id := n.Type + " " + n.Label
		if _, ok := g.nodes[id]; !ok {
			g.nodes[id] = n
			i := itemView(s, n)
			i.ID, i.Pinned = id, slices.Contains(pins, casefile.Pin{Type: n.Type, Label: n.Label})
			if i.State == "" {
				i.State = stateOf(sc, i.Target)
			}
			g.at[id] = len(g.Items)
			g.Items = append(g.Items, i)
		}
		return id
	}
	for _, t := range s.Targets {
		switch {
		case t.URL != "", t.Kind == RangeTarget, strings.HasPrefix(t.Name, "*."):
		case t.Kind == HostTarget:
			add(graph.Node{Type: graph.Host, Label: t.Name})
		default:
			add(graph.Node{Type: graph.Domain, Label: t.Name})
		}
	}
	finder := sc.Finder()
	shows := func(label string) bool { return len(finder.Find(label)) == 0 }
	var allowed []graph.Link
	for _, l := range links {
		if l.Label == graph.LeadsTo {
			l.Evidence = led[l.From.Label+" "+l.To.Label]
		}
		if l.Label == graph.FoundOn {
			l.Evidence = s.living(number(l.From.Label))
		}
		from, to := add(l.From), add(l.To)
		v := GraphLink{From: from, To: to, Words: l.Label, Back: backwards[l.Label], Evidence: l.Evidence, How: s.how(l)}
		if g.Item(from).Column > g.Item(to).Column {
			v.From, v.To, v.Words, v.Back = v.To, v.From, v.Back, v.Words
		}
		g.Links = append(g.Links, v)
		if shows(l.From.Label) && shows(l.To.Label) {
			allowed = append(allowed, l)
		}
	}
	g.allowed = graph.New(allowed)
	slices.SortStableFunc(g.Items, func(a, b GraphItem) int {
		if a.Column != b.Column {
			return a.Column - b.Column
		}
		if a.Pinned != b.Pinned {
			return map[bool]int{true: -1, false: 1}[a.Pinned]
		}
		if a.Column == 3 {
			return cmp.Compare(a.Finding, b.Finding)
		}
		if d := compareHosts(a.Target, b.Target); d != 0 {
			return d
		}
		return a.Port.Number - b.Port.Number
	})
	for i, x := range g.Items {
		g.at[x.ID] = i
	}
	return g, nil
}

var backwards = map[string]string{
	graph.Offers: "is offered by", graph.LeadsTo: "is an address of", graph.IsAlias: "is also called", graph.FoundOn: "has the finding",
}

func itemView(s *Snapshot, n graph.Node) GraphItem {
	i := GraphItem{Column: slices.Index(graphTypes, n.Type), Title: n.Label, Target: n.Label}
	switch n.Type {
	case graph.Service:
		host, port, _ := strings.Cut(n.Label, " ")
		i.Target, i.Title, i.Sub = host, port, "not identified"
		for _, p := range s.Ports {
			if p.Host == host && p.Name() == port {
				i.Port, i.Evidence, i.New = p, p.Evidence, p.State == "newly open"
				i.Title = strings.TrimSpace(port + " " + p.Service())
				i.Sub = cmp.Or(p.Product, i.Sub)
			}
		}
	case graph.Finding:
		for _, f := range s.Findings {
			if f.ID == n.Label {
				i.Finding, i.Title, i.Sub, i.Severity = f.Number, f.ID+" "+f.Severity, f.Title, f.Severity
				i.Target, i.ToReview, i.Evidence = f.Host, f.State == 0, s.living(f.Number)
				i.State = strings.ToLower(FindingStates[f.State])
			}
		}
	}
	return i
}

// living is the first evidence of a finding that was not deleted.
func (s *Snapshot) living(finding int64) string {
	for _, f := range s.Findings {
		if f.Number != finding {
			continue
		}
		for _, n := range f.Evidence {
			if s.evidence(EvidenceID(n)).ID != "" {
				return EvidenceID(n)
			}
		}
	}
	return ""
}

// evidence finds evidence whose content is still there.
func (s *Snapshot) evidence(id string) Evidence {
	if i := slices.IndexFunc(s.Evidence, func(e Evidence) bool { return e.ID == id && !e.Deleted }); i >= 0 {
		return s.Evidence[i]
	}
	return Evidence{}
}

// how says in words what shows a link.
func (s *Snapshot) how(l graph.Link) string {
	if e := s.evidence(l.Evidence); e.ID != "" {
		return e.Title
	}
	switch l.Label {
	case graph.LeadsTo, graph.IsAlias:
		return "Rogue looked it up"
	case graph.FoundOn:
		return "written down by hand"
	}
	return "not saved"
}

// PinItem keeps an item at the top of the graph, or lets it go.
func (w *Workspace) PinItem(ctx context.Context, id string, on bool) error {
	kind, label, ok := strings.Cut(id, " ")
	if !ok || !slices.Contains(graphTypes, kind) {
		return errors.New("that is not in the graph")
	}
	return w.e.Case().SetPin(ctx, casefile.Pin{Type: kind, Label: label}, on)
}
