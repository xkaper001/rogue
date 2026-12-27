package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/graph"
	"github.com/xkaper001/rogue/internal/scope"
)

// Links says how the things in the case are connected. Both ends of a link must
// pass shows, so what it refuses can never be a step on the way to something.
func (e *Engine) Links(ctx context.Context, shows func(label string) bool) ([]graph.Link, error) {
	var links []graph.Link
	add := func(from, to graph.Node, label, evidence string) {
		if shows(from.Label) && shows(to.Label) {
			links = append(links, graph.Link{From: from, To: to, Label: label, Evidence: evidence})
		}
	}
	ports, err := e.c.Ports(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		if p.State == casefile.PortOpen {
			add(machine(p.Host), service(p.Host, p.Port, p.Protocol), graph.Offers, p.Evidence)
		}
	}
	known, err := e.Known(ctx)
	if err != nil && !errors.Is(err, casefile.ErrNoScope) {
		return nil, err
	}
	for name, l := range known.Lookups {
		for _, a := range l.Addrs {
			add(machine(name), machine(a.String()), graph.LeadsTo, "")
		}
		if l.Alias != "" {
			add(machine(name), machine(l.Alias), graph.IsAlias, "")
		}
	}
	findings, err := e.c.Findings(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		if f.Discarded || f.Host == "" {
			continue
		}
		at := machine(f.Host)
		if f.Port != 0 {
			at = service(f.Host, f.Port, f.Protocol)
		}
		shows := ""
		if len(f.Evidence) > 0 {
			shows = casefile.Evidence{Number: f.Evidence[0]}.ID()
		}
		add(graph.Node{Type: graph.Finding, Label: f.ID()}, at, graph.FoundOn, shows)
	}
	slices.SortFunc(links, func(a, b graph.Link) int { return strings.Compare(a.String(), b.String()) })
	return links, nil
}

func machine(s string) graph.Node {
	if _, err := scope.ParseAddr(s); err == nil {
		return graph.Node{Type: graph.Host, Label: s}
	}
	return graph.Node{Type: graph.Domain, Label: s}
}

func service(host string, port int, protocol string) graph.Node {
	return graph.Node{Type: graph.Service, Label: fmt.Sprintf("%s %d/%s", host, port, protocol)}
}
