package app

import (
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/graph"
)

// Route is the shortest way from one thing in the graph to another.
type Route struct {
	Items []GraphItem
	Steps []RouteStep // one less than the items
	Shows string      // in plain words
	Notes []string    // what is missing before it can go in a report
}

// RouteStep is one link on the way.
type RouteStep struct {
	Words    string // the whole step, such as "app.acme.test leads to 10.0.0.5"
	Link     string // only the link, such as "leads to"
	How      string
	Evidence string // "" if none is saved
}

// Whole reports whether every step has saved evidence.
func (r Route) Whole() bool {
	return !slices.ContainsFunc(r.Steps, func(s RouteStep) bool { return s.Evidence == "" })
}

// Route finds the shortest way between two items, with at most eight steps. An
// excluded item is never on the way, nor at an end of it.
func (g *Graph) Route(from, to string) (Route, bool) {
	a, ok1 := g.nodes[from]
	b, ok2 := g.nodes[to]
	if !ok1 || !ok2 || from == to {
		return Route{}, false
	}
	p, ok := g.allowed.Shortest(a, b)
	if !ok {
		return Route{}, false
	}
	at := a
	r := Route{Items: []GraphItem{g.Item(from)}}
	for _, l := range p.Links {
		next, words := l.To, l.Label
		if next == at {
			next, words = l.From, backwards[l.Label]
		}
		now, then := g.Item(at.Type+" "+at.Label), g.Item(next.Type+" "+next.Label)
		how := "not saved"
		for _, k := range g.Links {
			if k.From == now.ID && k.To == then.ID || k.From == then.ID && k.To == now.ID {
				how = k.How
			}
		}
		r.Items = append(r.Items, then)
		r.Steps = append(r.Steps, RouteStep{Words: now.words() + " " + words + " " + then.words(), Link: words, How: how, Evidence: l.Evidence})
		at = next
	}
	r.Shows, r.Notes = r.shows(), r.notes()
	return r, true
}

// words names an item in a sentence.
func (i GraphItem) words() string {
	switch graphTypes[i.Column] {
	case graph.Service:
		if i.Port.Product != "" {
			return i.Port.Product + " on port " + i.Port.Name()
		}
		return "port " + strings.Fields(i.Title)[0]
	case graph.Finding:
		_, id, _ := strings.Cut(i.ID, " ")
		return id
	}
	return i.Title
}

// shows tells the whole way in one or two sentences.
func (r Route) shows() string {
	var b strings.Builder
	for i, s := range r.Steps {
		switch {
		case i == 0:
			b.WriteString(sentenceStart(r.Items[0]) + " " + s.Link + " " + r.Items[1].words())
		case s.Link == backwards[graph.FoundOn]:
			b.WriteString(", where " + r.Items[i+1].words() + " was found")
		default:
			b.WriteString(", which " + s.Link + " " + r.Items[i+1].words())
		}
	}
	b.WriteString(".")
	for _, x := range r.Items {
		if x.Finding != 0 {
			b.WriteString(" " + x.words() + " says: " + strings.TrimSuffix(x.Sub, ".") + ".")
		}
	}
	return b.String()
}

func sentenceStart(i GraphItem) string {
	switch graphTypes[i.Column] {
	case graph.Domain:
		return "The name " + i.words()
	case graph.Host:
		return "The machine " + i.words()
	}
	return sentenceOf(i.words())
}

func (r Route) notes() (out []string) {
	for i, s := range r.Steps {
		if s.Evidence == "" {
			out = append(out, "Step "+strconv.Itoa(i+1)+" has no saved evidence.")
		}
	}
	if len(out) == 0 {
		out = append(out, "Every step has saved evidence.")
	}
	for _, x := range r.Items {
		if x.ToReview {
			out = append(out, x.words()+" still needs your review before it goes in the report.")
		}
	}
	return out
}
