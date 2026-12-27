package app

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
)

// How a port differs from an earlier scan.
const (
	NewPort       = casefile.New
	DifferentPort = casefile.Different
	MissingPort   = casefile.Missing
	BlockedPort   = casefile.NotTested
	SamePort      = casefile.Same
)

// Change is one port in two scans of a host.
type Change struct {
	What string
	Port string // such as 80/tcp
	Is   string // what answers, now or the last time it was seen
	Was  string // for a different port: how it was before
}

// ScanRef is a scan that others can be compared with.
type ScanRef struct {
	Evidence int64
	ID       string
	Title    string
	At       time.Time
	Partial  bool // it was cut off
}

// Comparison is a scan next to an earlier one of the same host.
type Comparison struct {
	Host          string
	Before, After ScanRef
	Ports         []Change
}

// Changed reports whether anything but the same was seen.
func (c Comparison) Changed() bool {
	return slices.ContainsFunc(c.Ports, func(p Change) bool { return p.What != SamePort })
}

// WhyMissing explains a port that a newer scan does not name.
const WhyMissing = "This scan may not have looked. That doesn’t mean it’s closed."

// WhyBlocked explains a port that the firewall kept a scan from reaching.
const WhyBlocked = "The firewall blocked it, so this says nothing about the port."

// Compare sets a scan next to another one for each host it looked at. With 0 it
// takes the scan before it.
func (t *Timeline) Compare(evidence, with int64) []Comparison {
	var out []Comparison
	for _, s := range t.scans {
		if s.Evidence != EvidenceID(evidence) {
			continue
		}
		earlier := casefile.Earlier(t.scans, s)
		if with != 0 {
			earlier = slices.DeleteFunc(earlier, func(o casefile.Scan) bool { return o.Evidence != EvidenceID(with) })
		}
		if len(earlier) == 0 {
			continue
		}
		c := Comparison{Host: s.Host, Before: t.ref(earlier[0]), After: t.ref(s)}
		for _, p := range casefile.Compare(earlier[0], s) {
			c.Ports = append(c.Ports, changeView(p))
		}
		out = append(out, c)
	}
	return out
}

// Latest compares each host's newest scan that has an earlier one with that one.
func (t *Timeline) Latest() []Comparison {
	scans := slices.Clone(t.scans)
	slices.SortStableFunc(scans, func(a, b casefile.Scan) int {
		return cmp.Or(b.SeenAt.Compare(a.SeenAt), cmp.Compare(number(b.Evidence), number(a.Evidence)))
	})
	found := map[string]Comparison{}
	for _, s := range scans {
		if _, ok := found[s.Host]; ok {
			continue
		}
		for _, c := range t.Compare(number(s.Evidence), 0) {
			if c.Host == s.Host {
				found[s.Host] = c
			}
		}
	}
	var out []Comparison
	for _, host := range slices.Sorted(maps.Keys(found)) {
		out = append(out, found[host])
	}
	return out
}

// Earlier lists the scans that a scan can be compared with, newest first.
func (t *Timeline) Earlier(evidence int64) []ScanRef {
	var out []ScanRef
	for _, s := range t.scans {
		if s.Evidence != EvidenceID(evidence) {
			continue
		}
		for _, o := range casefile.Earlier(t.scans, s) {
			if r := t.ref(o); !slices.ContainsFunc(out, func(x ScanRef) bool { return x.ID == r.ID }) {
				out = append(out, r)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b ScanRef) int { return b.At.Compare(a.At) })
	return out
}

// hosts lists the hosts that a scan saw a port of.
func (t *Timeline) hosts(id string) (out []string) {
	for _, s := range t.scans {
		if s.Evidence == id {
			out = append(out, s.Host)
		}
	}
	return out
}

func (t *Timeline) ref(s casefile.Scan) ScanRef {
	return ScanRef{Evidence: number(s.Evidence), ID: s.Evidence, Title: cmp.Or(t.titles[s.Evidence], "Scan"), At: s.SeenAt, Partial: s.Partial}
}

func changeView(p casefile.PortChange) Change {
	x := p.Port()
	port := Port{Number: x.Port, Protocol: x.Protocol}
	out := Change{What: p.What, Port: port.Name()}
	words := func(s casefile.Service) string {
		return cmp.Or(strings.TrimSpace(s.Product+" "+s.Version), port.Service(), "not identified")
	}
	out.Is = words(x)
	switch p.What {
	case BlockedPort:
		out.Is = words(p.Before)
	case DifferentPort:
		out.Was = words(p.Before)
		if p.Before.State != p.After.State {
			out.Is, out.Was = portState(p.After.State)+", "+out.Is, portState(p.Before.State)+", "+out.Was
		}
	}
	return out
}

func portState(s casefile.PortState) string {
	return map[casefile.PortState]string{
		casefile.PortOpen: "open", casefile.PortClosed: "closed", casefile.PortFiltered: "filtered",
		casefile.PortOpenFiltered: "open or filtered", casefile.PortNotTested: "not tested",
	}[s]
}
