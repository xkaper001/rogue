// Package graph shows how the things in a case are connected. It is made from the
// case each time, so it can never disagree with it.
package graph

import (
	"fmt"
	"slices"
	"strings"
)

// The kinds of node.
const (
	Host    = "host"
	Service = "service"
	Domain  = "domain"
	Finding = "finding"
)

// The kinds of link.
const (
	Offers  = "offers"
	LeadsTo = "leads to"
	IsAlias = "is another name for"
	FoundOn = "was found on"
)

// Node is one thing in the case.
type Node struct{ Type, Label string }

// Link is a connection that some evidence shows.
type Link struct {
	From, To Node
	Label    string
	Evidence string
}

// Graph holds the links of a case.
type Graph struct{ links map[Node][]Link }

// New makes a graph. A link can be followed both ways.
func New(links []Link) *Graph {
	g := &Graph{links: map[Node][]Link{}}
	for _, l := range links {
		g.links[l.From] = append(g.links[l.From], l)
		g.links[l.To] = append(g.links[l.To], l)
	}
	return g
}

// Find returns the nodes with this label, whatever their kind.
func (g *Graph) Find(label string) []Node {
	var out []Node
	for n := range g.links {
		if strings.EqualFold(n.Label, label) {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, compare)
	return out
}

func compare(a, b Node) int {
	return strings.Compare(a.Type+" "+a.Label, b.Type+" "+b.Label)
}

// MostHops is how far a search goes.
const MostHops = 8

// Reach lists every node within so many links, nearest first, with the path of
// links that leads there. It visits each node once, so loops do no harm.
func (g *Graph) Reach(from Node, hops int) []Path {
	hops = min(hops, MostHops)
	seen := map[Node]bool{from: true}
	last := []Path{{At: from}}
	var out []Path
	for range hops {
		var next []Path
		for _, p := range last {
			for _, l := range g.links[p.At] {
				to := l.To
				if to == p.At {
					to = l.From
				}
				if !seen[to] {
					seen[to] = true
					next = append(next, Path{At: to, Links: append(slices.Clone(p.Links), l)})
				}
			}
		}
		out = append(out, next...)
		last = next
	}
	return out
}

// Path is a way to a node.
type Path struct {
	At    Node
	Links []Link
}

// Shortest finds the shortest path between two nodes.
func (g *Graph) Shortest(from, to Node) (Path, bool) {
	all := g.Reach(from, MostHops)
	if i := slices.IndexFunc(all, func(p Path) bool { return p.At == to }); i >= 0 {
		return all[i], true
	}
	return Path{}, false
}

func (l Link) String() string {
	s := fmt.Sprintf("%s %s: %s %s", l.From.Label, l.Label, l.To.Type, l.To.Label)
	if l.Evidence != "" {
		s += " (" + l.Evidence + ")"
	}
	return s
}
