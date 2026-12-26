package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/graph"
	"github.com/xkaper001/rogue/internal/scope"
)

const mostRows = 200

// table writes rows, and says how many did not fit.
type table struct {
	strings.Builder
	rows, more int
}

func (t *table) head(s string) {
	t.note()
	t.rows = 0
	t.WriteString(s + "\n")
}

func (t *table) row(format string, a ...any) {
	if t.rows++; t.rows > mostRows {
		t.more++
		return
	}
	// What a target sent must not look like a row of its own.
	t.WriteString("- " + strings.Join(strings.Fields(fmt.Sprintf(format, a...)), " ") + "\n")
}

func (t *table) note() {
	if t.more > 0 {
		fmt.Fprintf(t, "- and %d more\n", t.more)
	}
	t.more = 0
}

func (t *table) done(empty string) string {
	t.note()
	if t.Len() == 0 {
		return empty
	}
	return t.String()
}

func ago(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func (b *toolbox) portRow(t *table, p casefile.PortSeen) {
	t.row("%s %d/%s %s %s %s (%s, %s)", p.Host, p.Port, p.Protocol, strings.ReplaceAll(string(p.State), "_", " "), p.Product, p.Version, p.Evidence, ago(b.now().Sub(p.SeenAt)))
}

func (b *toolbox) caseSummary(ctx context.Context, _ args) (string, error) {
	c := b.e.Case()
	var t table
	known, err := b.e.Known(ctx)
	if errors.Is(err, casefile.ErrNoScope) {
		return "This workspace has no scope yet, so nothing may be tested. The operator has to add one.", nil
	} else if err != nil {
		return "", err
	}
	t.head("In scope:")
	excluded := false
	for _, e := range known.Entries {
		if e.Rule == scope.Exclude {
			excluded = true
		} else if b.f.Shows(e.Value) {
			covers := ""
			if e.Covers != "" {
				covers = "(" + strings.ReplaceAll(string(e.Covers), "_", " ") + ")"
			}
			t.row("%s %s", e.Value, covers)
		}
	}
	if excluded {
		t.row("some things are excluded. You are not told which, and Rogue refuses anything that would touch them")
	}
	rev, err := c.CurrentScope(ctx)
	if err != nil {
		return "", err
	}
	if _, err := rev.Terms.Allowed(b.now()); err != nil {
		t.row("nothing may be sent now: %v", err)
	}
	if on, why := b.e.Gateway(); !on {
		t.row("the network gateway is not running: %s", why)
	}
	ports, err := c.Ports(ctx)
	if err != nil {
		return "", err
	}
	open := false
	for _, p := range ports {
		if p.State != casefile.PortOpen || !b.f.Shows(p.Host) {
			continue
		}
		if !open {
			open = true
			t.head("Open ports:")
		}
		b.portRow(&t, p)
	}
	if !open {
		t.head("No open ports are known yet.")
	}
	if err := b.pages(ctx, &t, time.Time{}); err != nil {
		return "", err
	}
	if err := b.findings(ctx, &t); err != nil {
		return "", err
	}
	if err := b.actions(ctx, &t, 10, time.Time{}); err != nil {
		return "", err
	}
	return t.done(""), nil
}

func (b *toolbox) pages(ctx context.Context, t *table, since time.Time) error {
	c := b.e.Case()
	pages, err := c.Pages(ctx)
	if err != nil {
		return err
	}
	leads, err := c.Leads(ctx)
	if err != nil {
		return err
	}
	list, err := c.EvidenceList(ctx)
	if err != nil {
		return err
	}
	fresh := map[string]bool{}
	for _, e := range list {
		fresh[e.ID()] = !e.CreatedAt.Before(since)
	}
	first := true
	for _, p := range pages {
		if !fresh[p.Evidence] || !b.f.Shows(p.URL) || !b.f.Shows(p.Site) {
			continue
		}
		if first {
			first = false
			t.head("Web pages:")
		}
		t.row("%s %d %q %s (%s)", p.URL, p.Status, p.Title, strings.Join(p.Technologies, ", "), p.Evidence)
	}
	first = true
	for _, l := range leads {
		if !fresh[l.Evidence] || !b.f.Shows(l.Site) || !b.f.Shows(l.Title) {
			continue
		}
		if first {
			first = false
			t.head("Leads that nobody checked, from tools:")
		}
		t.row("%s %s %s (%s)", l.Severity, l.Title, l.Site, l.Evidence)
	}
	return nil
}

func (b *toolbox) actions(ctx context.Context, t *table, most int, since time.Time) error {
	list, err := b.e.Case().LastActions(ctx, most)
	if err != nil {
		return err
	}
	evidence, err := b.e.Case().EvidenceList(ctx)
	if err != nil {
		return err
	}
	made := map[int64][]string{}
	for _, e := range evidence {
		made[e.Action] = append(made[e.Action], e.ID())
	}
	first := true
	for _, a := range list {
		if !a.EndedAt.IsZero() && a.EndedAt.Before(since) || !b.f.Shows(a.Command) {
			continue
		}
		if first {
			first = false
			t.head("Last actions, newest first:")
		}
		t.row("%s by the %s: %s %s %s", strings.ReplaceAll(string(a.State), "_", " "), a.Actor, a.Command, a.Reason, strings.Join(made[a.ID], " "))
	}
	return nil
}

func (b *toolbox) whatChanged(ctx context.Context, in args) (string, error) {
	hours := in.num("hours")
	if hours <= 0 {
		hours = 24
	}
	since := b.now().Add(-time.Duration(min(hours, 24*365)) * time.Hour)
	var t table
	ports, err := b.e.Case().Ports(ctx)
	if err != nil {
		return "", err
	}
	for _, p := range ports {
		if p.SeenAt.Before(since) || !b.f.Shows(p.Host) {
			continue
		}
		history, err := b.e.Case().PortHistory(ctx, p.Host, p.Port)
		if err != nil {
			return "", err
		}
		before := ""
		for _, h := range history {
			if h.Protocol == p.Protocol && h.SeenAt.Before(since) {
				before = strings.TrimSpace(fmt.Sprint(h.State, " ", h.Product, " ", h.Version))
			}
		}
		now := strings.TrimSpace(fmt.Sprint(p.State, " ", p.Product, " ", p.Version))
		switch before {
		case now:
			continue
		case "":
			before = "not seen"
		}
		if t.Len() == 0 {
			t.head("Ports:")
		}
		t.row("%s %d/%s was %s, now %s (%s)", p.Host, p.Port, p.Protocol, before, now, p.Evidence)
	}
	if err := errors.Join(b.pages(ctx, &t, since), b.actions(ctx, &t, 50, since)); err != nil {
		return "", err
	}
	return t.done(fmt.Sprintf("Nothing changed in the last %d hours.", hours)), nil
}

func (b *toolbox) listPorts(ctx context.Context, in args) (string, error) {
	ports, err := b.e.Case().Ports(ctx)
	if err != nil {
		return "", err
	}
	var t table
	host := strings.ToLower(in.str("host"))
	for _, p := range ports {
		if host != "" && p.Host != host || in.str("all") != "true" && p.State != casefile.PortOpen || !b.f.Shows(p.Host) {
			continue
		}
		b.portRow(&t, p)
	}
	return t.done("No such ports are known. That can also mean that nobody looked."), nil
}

func (b *toolbox) portHistory(ctx context.Context, in args) (string, error) {
	host := strings.ToLower(in.str("host"))
	if !b.f.Shows(host) {
		return "", refuse("This is excluded.")
	}
	list, err := b.e.Case().PortHistory(ctx, host, in.num("port"))
	if err != nil {
		return "", err
	}
	var t table
	for _, s := range list {
		t.row("%s %d/%s %s %s %s (%s)", s.SeenAt.Format("2006-01-02 15:04"), s.Port, s.Protocol, strings.ReplaceAll(string(s.State), "_", " "), s.Product, s.Version, s.Evidence)
	}
	return t.done("Nothing was ever seen there."), nil
}

// getEvidence gives the text of evidence, after asking the operator.
func (b *toolbox) getEvidence(ctx context.Context, in args) (string, error) {
	number, err := evidenceNumber(in.str("id"))
	if err != nil {
		return "", err
	}
	record, err := b.e.Case().Evidence(ctx, number)
	if err != nil {
		return "", refuse("There is no %s.", in.str("id"))
	}
	if !record.DeletedAt.IsZero() {
		return "", refuse("The content of %s was deleted.", record.ID())
	}
	if record.Kind == casefile.Screenshot {
		return "", refuse("%s is a picture. Pictures are never sent.", record.ID())
	}
	content, err := b.e.Content(ctx, number)
	if err != nil {
		return "", err
	}
	raw := content.Text
	if content.Cut {
		raw += "\n[the rest of the file is too long to read here]\n"
	}
	out := ""
	if content.Facts != nil {
		out = b.facts(*content.Facts)
		// The original of a format Rogue knows says things about a host without
		// naming it on the same line. So it is only read if nothing is hidden.
		if len(b.f.find.Find(raw)) > 0 {
			raw = ""
			out += "\n[the original is not shown, because it also holds something excluded]\n"
		}
	}
	if raw != "" {
		out += "\n" + b.f.short(ctx, pick(b.f.full(raw), in), record.ID())
	}
	b.quoted = append(b.quoted, number)
	return b.shared(ctx, record.ID(), strings.TrimSpace(out))
}

// pick keeps the lines that were asked for, with their numbers.
func pick(text string, in args) string {
	from, to, search := in.num("from_line"), in.num("to_line"), strings.ToLower(in.str("search"))
	if from <= 0 && to <= 0 && search == "" {
		return text
	}
	var b strings.Builder
	i := 0
	for line := range strings.Lines(text) {
		if i++; i < from || to > 0 && i > to || search != "" && !strings.Contains(strings.ToLower(line), search) {
			continue
		}
		b.WriteString(strconv.Itoa(i) + ": " + strings.TrimRight(line, "\r\n") + "\n")
	}
	if b.Len() == 0 {
		return "No line matches.\n"
	}
	return b.String()
}

// shared returns the text once the operator agreed to share it.
func (b *toolbox) shared(ctx context.Context, what, text string) (string, error) {
	text = b.f.Words(ctx, text)
	ok, err := b.share(ctx, Share{What: what, Text: text})
	if err != nil {
		return "", err
	}
	if !ok {
		return "", refuse("The operator does not want to share %s. Go on without it, and do not ask for it in another way.", what)
	}
	return text, nil
}

// facts writes what Rogue read in evidence, without anything excluded.
func (b *toolbox) facts(f casefile.Facts) string {
	var t table
	for _, a := range f.Assets {
		if b.f.Shows(a.Value) {
			t.row("%s %s answered or was named", a.Kind, a.Value)
		}
	}
	for _, s := range f.Services {
		if b.f.Shows(s.Host) {
			t.row("%s %d/%s %s %s %s", s.Host, s.Port, s.Protocol, strings.ReplaceAll(string(s.State), "_", " "), s.Product, s.Version)
		}
	}
	for _, p := range f.Pages {
		if b.f.Shows(p.URL) && b.f.Shows(p.Site) {
			t.row("%s %d, %d bytes, %q %s %s", p.URL, p.Status, p.Size, p.Title, p.Redirect, strings.Join(p.Technologies, ", "))
		}
	}
	for _, l := range f.Leads {
		if b.f.Shows(l.Site) && b.f.Shows(l.Title) {
			t.row("lead: %s %s %s", l.Severity, l.Title, l.Site)
		}
	}
	for _, a := range f.Addresses {
		if b.f.Shows(a.Name) && b.f.Shows(a.Address) {
			t.row("%s leads to %s", a.Name, a.Address)
		}
	}
	return t.done("Rogue read nothing in it that the case keeps.")
}

func (b *toolbox) findings(ctx context.Context, t *table) error {
	list, err := b.e.Case().Findings(ctx)
	if err != nil {
		return err
	}
	first := true
	for _, f := range list {
		if f.Discarded || !b.f.Shows(f.Host) || !b.f.Shows(f.Title) {
			continue
		}
		if first {
			first = false
			t.head("Findings:")
		}
		where := f.Host
		if f.Port != 0 {
			where += fmt.Sprintf(" %d/%s", f.Port, f.Protocol)
		}
		var shows []string
		for _, n := range f.Evidence {
			shows = append(shows, casefile.Evidence{Number: n}.ID())
		}
		t.row("%s %s, %s, %s: %s (%s)", f.ID(), f.Severity, strings.ReplaceAll(string(f.State), "_", " "), where, f.Title, strings.Join(shows, " "))
	}
	return nil
}

func (b *toolbox) listFindings(ctx context.Context, _ args) (string, error) {
	var t table
	err := b.findings(ctx, &t)
	return t.done("There are no findings yet."), err
}

func (b *toolbox) proposeFinding(ctx context.Context, in args) (string, error) {
	f := casefile.FindingText{Title: in.str("title"), Summary: in.str("summary"), Severity: strings.ToLower(in.str("severity")), Uncertain: in.str("uncertain"), Fix: in.str("fix"),
		Host: strings.ToLower(in.str("host")), Port: in.num("port"), Protocol: in.str("protocol")}
	if f.Port != 0 && f.Protocol == "" {
		f.Protocol = "tcp"
	}
	for _, id := range in.list("evidence") {
		n, err := evidenceNumber(id)
		if err != nil {
			return "", err
		}
		if !slices.Contains(f.Evidence, n) {
			f.Evidence = append(f.Evidence, n)
		}
	}
	number, err := b.e.Case().AddFinding(ctx, string(action.Agent), f)
	if err != nil {
		if ctx.Err() != nil {
			return "", err
		}
		return "", refuse("The finding was not saved: %v.", err)
	}
	return fmt.Sprintf("Saved as %s. The operator reviews it.", casefile.Finding{Number: number}.ID()), nil
}

// links makes the graph of the case.
func (b *toolbox) links(ctx context.Context) (*graph.Graph, error) {
	c := b.e.Case()
	var links []graph.Link
	add := func(from, to graph.Node, label, evidence string) {
		if b.f.Shows(from.Label) && b.f.Shows(to.Label) {
			links = append(links, graph.Link{From: from, To: to, Label: label, Evidence: evidence})
		}
	}
	machine := func(s string) graph.Node {
		if _, err := scope.ParseAddr(s); err == nil {
			return graph.Node{Type: graph.Host, Label: s}
		}
		return graph.Node{Type: graph.Domain, Label: s}
	}
	service := func(host string, port int, protocol string) graph.Node {
		return graph.Node{Type: graph.Service, Label: fmt.Sprintf("%s %d/%s", host, port, protocol)}
	}
	ports, err := c.Ports(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		if p.State == casefile.PortOpen {
			add(machine(p.Host), service(p.Host, p.Port, p.Protocol), "offers", p.Evidence)
		}
	}
	known, err := b.e.Known(ctx)
	if err != nil && !errors.Is(err, casefile.ErrNoScope) {
		return nil, err
	}
	for name, l := range known.Lookups {
		for _, a := range l.Addrs {
			add(machine(name), machine(a.String()), "leads to", "")
		}
		if l.Alias != "" {
			add(machine(name), machine(l.Alias), "is another name for", "")
		}
	}
	findings, err := c.Findings(ctx)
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
		add(graph.Node{Type: graph.Finding, Label: f.ID()}, at, "was found on", shows)
	}
	slices.SortFunc(links, func(a, b graph.Link) int { return strings.Compare(a.String(), b.String()) })
	return graph.New(links), nil
}

func (b *toolbox) graphPaths(ctx context.Context, in args) (string, error) {
	g, err := b.links(ctx)
	if err != nil {
		return "", err
	}
	from := g.Find(in.str("from"))
	if len(from) == 0 {
		return "Nothing in the case is connected to that.", nil
	}
	var t table
	if in.str("to") == "" {
		for _, p := range g.Reach(from[0], 2) {
			t.row("%s", p.Links[len(p.Links)-1])
		}
		return t.done(""), nil
	}
	for _, to := range g.Find(in.str("to")) {
		if p, ok := g.Shortest(from[0], to); ok {
			for _, l := range p.Links {
				t.row("%s", l)
			}
			return t.done("They are the same."), nil
		}
	}
	return "The case shows no connection between them.", nil
}

func (b *toolbox) vpnStatus(context.Context, args) (string, error) {
	v, err := b.e.VPN()
	if err != nil || v == nil {
		return "This workspace has no VPN.", err
	}
	out := "The VPN is " + v.State.State + "."
	if v.Holds() {
		out += " Nothing starts until it is up. The operator connects it."
	}
	return out, nil
}
