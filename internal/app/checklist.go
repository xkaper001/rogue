package app

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/method"
)

// Checklists names the lists that every target has.
var Checklists = method.Names()

// CheckItem is one line of a checklist.
type CheckItem struct {
	ID, Title, Means string
	Tick             string // how Rogue ticks it, or "" if only a person can
	Done, Skipped    bool
	By               string // "you" if a person ticked or skipped it, "Rogue" if the case proves it
	Reason           string // what the person said
	Proof            string // evidence, a finding or a report version
	Now              string // for an open one: how far it is
	Left             []string
}

// CheckGroup is a stage of the work.
type CheckGroup struct {
	Title string
	Items []CheckItem
}

// Checklist is every list for one target.
type Checklist struct {
	Target string
	Lists  [][]CheckGroup // in the order of Checklists
}

// Checkable lists the targets that can have a checklist: not a whole range, and
// nothing that must not be touched.
func (s *Snapshot) Checkable() (out []Target) {
	for _, t := range s.Targets {
		if t.Kind != RangeTarget && t.State != Excluded {
			out = append(out, t)
		}
	}
	return out
}

// Checklist works out what the case proves about a target now, and adds what a
// person decided.
func (w *Workspace) Checklist(ctx context.Context, target string) (*Checklist, error) {
	facts, err1 := w.checkFacts(ctx, target)
	ticks, err2 := w.e.Case().Ticks(ctx, target)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	out := &Checklist{Target: target}
	for _, l := range method.Lists {
		var groups []CheckGroup
		for _, g := range l.Groups {
			v := CheckGroup{Title: g.Title}
			for _, i := range g.Items {
				v.Items = append(v.Items, checkView(i, facts, ticks))
			}
			groups = append(groups, v)
		}
		out.Lists = append(out.Lists, groups)
	}
	return out, nil
}

func checkView(i method.Item, f method.Facts, ticks []casefile.Tick) CheckItem {
	r := i.Check(f)
	c := CheckItem{ID: i.ID, Title: i.Title, Means: i.Means, Tick: i.Tick, Done: r.Done, Proof: r.Proof, Now: r.Now, Left: r.Left}
	if r.Done {
		c.By = who("rogue")
	}
	for _, t := range ticks {
		if t.Item == i.ID {
			c.Done, c.Skipped, c.By, c.Reason = !t.Skipped, t.Skipped, who(t.Who), t.Reason
		}
	}
	return c
}

// TickItem saves that the operator checked an item or decided to skip it.
func (w *Workspace) TickItem(ctx context.Context, target, item string, skip bool, reason string) error {
	if _, ok := method.Find(item); !ok {
		return errors.New("there is no such item")
	}
	return w.e.Case().Tick(ctx, string(action.Operator), casefile.Tick{Target: target, Item: item, Skipped: skip, Reason: reason})
}

// UntickItem takes back what the operator decided.
func (w *Workspace) UntickItem(ctx context.Context, target, item string) error {
	return w.e.Case().Untick(ctx, string(action.Operator), target, item)
}

// checkFacts gathers what the case holds about a target.
func (w *Workspace) checkFacts(ctx context.Context, target string) (f method.Facts, err error) {
	c := w.e.Case()
	sc, err1 := w.scopeNow(ctx)
	ports, err2 := c.Ports(ctx)
	pages, err3 := c.Pages(ctx)
	leads, err4 := c.Leads(ctx)
	all, err5 := c.Findings(ctx)
	scans, err6 := c.Scans(ctx)
	work, err7 := c.Finished(ctx)
	evidence, err8 := c.EvidenceList(ctx)
	reports, err9 := c.Reports(ctx)
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8, err9); err != nil {
		return f, err
	}
	for _, r := range reports { // newest first. What the agent wrote does not count
		if r.Who == string(action.Operator) {
			f.Report = "version " + strconv.FormatInt(r.Number, 10) + " of the report"
			break
		}
	}
	// A name and its addresses are looked at together. What is excluded never
	// counts, because nobody may look at it.
	about := map[string]bool{strings.ToLower(target): true}
	for name, l := range sc.Lookups {
		for _, a := range l.Addrs {
			switch addr := a.Unmap().String(); {
			case name == strings.ToLower(target) && stateOf(sc, addr) == InScope:
				about[addr] = true
			case addr == target && stateOf(sc, name) == InScope:
				about[name] = true
			}
		}
	}
	there := map[string]bool{}
	for _, e := range evidence {
		there[e.ID()] = e.DeletedAt.IsZero()
	}
	for _, s := range scans {
		if about[s.Host] && !s.Partial && f.Scan == "" && s.Looked() {
			f.Scan = s.Evidence
		}
	}
	// What is known about each port, by its number.
	prints, looked := map[int]string{}, map[int]string{}
	web := map[int]bool{}
	for _, p := range pages {
		if host, port := place(p.Site); about[host] && there[p.Evidence] {
			f.Page, web[port] = cmp.Or(f.Page, p.Evidence), true
			looked[port] = p.Evidence
		}
	}
	for _, x := range work {
		host, port := place(cmp.Or(x.Fields["url"], x.Fields["target"], x.Fields["name"]))
		if !about[host] {
			continue
		}
		switch action.Kind(x.Kind) {
		case action.FullPortScan:
			f.AllPorts = x.Evidence
		case action.ServiceScan:
			if x.Fields["ports"] == "65535" {
				f.AllPorts = x.Evidence
			}
		case action.DNSLookup:
			f.Lookup = x.Evidence
		case action.WebFingerprint:
			f.Tech, prints[port], looked[port] = x.Evidence, x.Evidence, x.Evidence
		case action.PageCheck:
			looked[port] = x.Evidence
		case action.ContentDiscovery:
			f.Discovery, looked[port] = x.Evidence, x.Evidence
		case action.KnownIssues:
			f.Issues, looked[port] = x.Evidence, x.Evidence
		}
	}
	for _, l := range leads {
		if host, _ := place(l.Site); about[host] {
			f.Leads++
		}
	}
	for _, x := range all {
		if x.Discarded || !about[strings.ToLower(x.Host)] {
			continue
		}
		kept := slices.ContainsFunc(x.Evidence, func(n int64) bool { return there[EvidenceID(n)] })
		f.Findings = append(f.Findings, method.Finding{ID: x.ID(), Settled: x.State != casefile.NeedsReview, Evidence: kept})
		if x.Port != 0 && kept {
			looked[x.Port] = x.ID()
		}
	}
	for _, p := range ports {
		if !about[p.Host] || p.State != casefile.PortOpen {
			continue
		}
		v := method.Port{Name: strconv.Itoa(p.Port) + "/" + p.Protocol, Product: strings.TrimSpace(p.Product + " " + p.Version), Evidence: p.Evidence}
		if p.Protocol == "tcp" {
			v.Print, v.Looked = prints[p.Port], looked[p.Port]
			v.Web = web[p.Port] || v.Print != "" || isWeb(p.Port, p.Product)
		}
		f.Ports = append(f.Ports, v)
	}
	return f, nil
}

// place splits an address of a page, or a host with or without a port.
func place(s string) (host string, port int) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", 0
	}
	port, _ = strconv.Atoi(u.Port())
	if port == 0 {
		port = map[string]int{"http": 80, "https": 443}[u.Scheme]
	}
	return strings.ToLower(u.Hostname()), port
}

// isWeb guesses whether a web server answers, from the port and the program.
func isWeb(port int, product string) bool {
	product = strings.ToLower(product)
	return slices.Contains([]int{80, 443, 8000, 8080, 8443, 8888}, port) ||
		slices.ContainsFunc([]string{"http", "nginx", "apache", "tomcat", "iis", "caddy", "jetty"}, func(w string) bool { return strings.Contains(product, w) })
}
