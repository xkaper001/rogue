package app

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

// What the scope says about a target.
const (
	InScope     = "in scope"
	NeedsReview = "needs review"
	Excluded    = "excluded"
)

// The kinds of target.
const (
	HostTarget  = "host"
	RangeTarget = "range"
	NameTarget  = "name"
)

// Snapshot is the whole case at one moment, ready to draw.
type Snapshot struct {
	Mode       string
	HasAI      bool       // an AI was added, so there is an agent
	Lesson     *LessonNow // nil if none was started
	Level      string     // how much help the coach gives
	NoLessons  string     // why there are none here, or ""
	Work       *Goal      // what the agent works on, or worked on last
	Away       *Away      // what came of it, if it had a brief
	Name, Goal string
	Targets    []Target
	Ports      []Port
	Pages      []Page
	Leads      []Lead
	Findings   []Finding
	Evidence   []Evidence
	Jobs       []Job
	Scope      Scope
	Known      map[string]bool // every host and name that was seen
	NoGateway  bool            // nobody needs to be asked about running without the gateway
	VPN        *VPN            // nil without one

	Servers      []ServerUse // the MCP servers that are on
	Proxy        ProxyState
	ProxyBlocked []string // what the traffic proxy or the gateway refused, newest first
}

// Target is something in the list on the left.
type Target struct {
	Name, Kind, State string
	URL               string // for a target that is one website
	Whole             bool   // for a name: the whole server may be tested
	Open              int    // open ports
	LastScan          time.Time
}

// Port is a port and what was seen on it.
type Port struct {
	Host      string
	Number    int
	Protocol  string
	Product   string
	State     string // in words
	SeenAt    time.Time
	FirstSeen time.Time
	Evidence  string
	FirstIn   string // the evidence it was first seen in
}

// Name is how the port is written, such as 80/tcp.
func (p Port) Name() string { return strconv.Itoa(p.Number) + "/" + p.Protocol }

// IsOpen reports whether something answered the last time anyone looked.
func (p Port) IsOpen() bool { return strings.HasSuffix(p.State, "open") }

// Page is a web page that was seen.
type Page struct {
	Site, URL, Title, Evidence string
	Status                     int
}

// Lead is something a tool thinks may be wrong. It is not a finding.
type Lead struct{ Site, Title, Severity, Evidence string }

// Evidence is one line of the evidence list.
type Evidence struct {
	Number               int64
	ID, Title, About     string
	Command, By, Kind    string
	Host                 string // where the tool ran
	At                   time.Time
	Findings             []string
	Incomplete, Deleted  bool
	DeletedBy, DeletedOn string
}

// Job is one action.
type Job struct {
	ID               int64
	Goal             int64 // that it was for, or 0
	Title, About     string
	Command, By      string
	Call             bool   // it used a server, not a command
	Host             string // where it ran
	State, Reason    string
	Running, Waiting bool
	Started, Ended   time.Time
	Limit            time.Duration
	Evidence         []string
	Reaches          []string
	Blocked          []string // what the gateway stopped it from reaching
}

// Load reads the case.
func (w *Workspace) Load(ctx context.Context) (*Snapshot, error) {
	c := w.e.Case()
	s := &Snapshot{Name: c.Name(), Mode: w.Mode()}
	var errs []error
	keep := func(err error) { errs = append(errs, err) }
	_, err := w.chosenAI()
	s.HasAI = !errors.Is(err, ErrNoAI)
	s.Goal, err = c.Setting(ctx, GoalSetting)
	keep(err)
	s.NoGateway, err = w.GatewayAllowed(ctx)
	keep(err)
	s.VPN, err = w.vpn()
	keep(err)
	keep(w.serversNow(ctx, s))
	sc, err := w.scopeNow(ctx)
	keep(err)
	ports, err := c.Ports(ctx)
	keep(err)
	assets, err := c.Assets(ctx)
	keep(err)
	s.Known = map[string]bool{}
	for _, a := range assets {
		s.Known[a.Value] = true
	}
	s.Ports = portViews(ports)
	s.Targets = targetViews(sc, s.Ports, assets)
	pages, err := c.Pages(ctx)
	keep(err)
	for _, p := range pages {
		s.Pages = append(s.Pages, Page{p.Site, p.URL, p.Title, p.Evidence, p.Status})
	}
	leads, err := c.Leads(ctx)
	keep(err)
	for _, l := range leads {
		s.Leads = append(s.Leads, Lead{l.Site, l.Title, l.Severity, l.Evidence})
	}
	evidence, err := c.EvidenceList(ctx)
	keep(err)
	actions, err := c.LastActions(ctx, 200)
	keep(err)
	blocked, err := c.BlockedBy(ctx)
	keep(err)
	about := map[int64]string{}
	for _, a := range actions {
		j := jobView(a)
		about[a.ID] = j.About
		for _, e := range evidence {
			if e.Action == a.ID {
				j.Evidence = append(j.Evidence, e.ID())
			}
		}
		slices.Sort(j.Evidence)
		for _, b := range blocked[a.ID] {
			j.Blocked = append(j.Blocked, b.String())
		}
		s.Jobs = append(s.Jobs, j)
	}
	for _, e := range evidence {
		s.Evidence = append(s.Evidence, evidenceView(e, about[e.Action]))
	}
	s.Findings, err = w.findings(ctx)
	keep(err)
	s.Scope, err = w.scopeView(ctx)
	keep(err)
	s.Work, err = w.goal(ctx)
	keep(err)
	if s.Work != nil && s.Work.Brief != nil {
		list, err := c.SkippedOf(ctx, s.Work.ID)
		keep(err)
		var skipped []Job
		for _, a := range list {
			j := jobView(a)
			if !slices.ContainsFunc(skipped, func(o Job) bool { return o.Title == j.Title && o.About == j.About && o.Command == j.Command }) {
				skipped = append(skipped, j)
			}
		}
		s.Away = s.away(skipped)
	}
	s.Lesson, err = w.study(ctx, nil)
	keep(err)
	p, err := w.a.learner()
	keep(err)
	s.Level = string(p.Level)
	if err := w.MayPractise(ctx); err != nil {
		s.NoLessons = err.Error()
	}
	return s, errors.Join(errs...)
}

func (w *Workspace) scopeNow(ctx context.Context) (scope.Context, error) {
	rev, err := w.e.Case().CurrentScope(ctx)
	if err != nil && !errors.Is(err, casefile.ErrNoScope) {
		return scope.Context{}, err
	}
	last, err := w.e.Case().LastLookups(ctx)
	return scope.Context{Entries: rev.Entries, Lookups: last}, err
}

// stateOf says what the scope thinks of a host. It is only for the list: every
// action is checked again, with fresh addresses, before it runs.
func stateOf(sc scope.Context, host string) string {
	if _, hit := sc.Mentions(host); hit {
		return Excluded
	}
	if addr, err := scope.ParseAddr(host); err == nil {
		if sc.Check(scope.Target{Addrs: scope.Single(addr)}).Verdict == scope.InScope {
			return InScope
		}
		return NeedsReview
	}
	for _, e := range sc.Entries {
		if e.Rule == scope.Include && e.Matches(host) {
			return InScope
		}
	}
	return NeedsReview
}

func portViews(in []casefile.PortSeen) []Port {
	newest, oldest := map[string]time.Time{}, map[string]time.Time{}
	for _, p := range in {
		if p.SeenAt.After(newest[p.Host]) {
			newest[p.Host] = p.SeenAt
		}
		if o, ok := oldest[p.Host]; !ok || p.FirstSeen.Before(o) {
			oldest[p.Host] = p.FirstSeen
		}
	}
	var out []Port
	for _, p := range in {
		state := portState(p.State)
		if p.State == casefile.PortOpen {
			switch latest := newest[p.Host]; {
			case p.SeenAt.Before(latest):
				state = "last seen open"
			case p.FirstSeen.Equal(latest) && oldest[p.Host].Before(latest):
				state = "newly open"
			}
		}
		out = append(out, Port{
			Host: p.Host, Number: p.Port, Protocol: p.Protocol, Product: strings.TrimSpace(p.Product + " " + p.Version), State: state,
			SeenAt: p.SeenAt, FirstSeen: p.FirstSeen, Evidence: p.Evidence, FirstIn: p.FirstEvidence,
		})
	}
	return out
}

func targetViews(sc scope.Context, ports []Port, assets []casefile.Asset) []Target {
	var out []Target
	add := func(t Target) {
		if !slices.ContainsFunc(out, func(o Target) bool { return o.Name == t.Name }) {
			out = append(out, t)
		}
	}
	for _, e := range sc.Entries {
		t := Target{Name: e.Value, State: InScope, Whole: e.Covers == scope.WholeServer}
		if e.Rule == scope.Exclude {
			t.State = Excluded
		}
		switch e.Type {
		case scope.TypeIP:
			t.Kind = HostTarget
			if t.State == InScope {
				t.State = stateOf(sc, t.Name)
			}
		case scope.TypeCIDR:
			t.Kind = RangeTarget
		case scope.TypeApp:
			t.Kind = NameTarget
			if u, err := url.Parse(e.Value); err == nil && u.Host != "" {
				t.URL = e.Value
			}
		default:
			t.Kind = NameTarget
		}
		add(t)
	}
	for _, a := range assets {
		switch a.Kind {
		case casefile.HostAsset:
			add(Target{Name: a.Value, Kind: HostTarget, State: stateOf(sc, a.Value)})
		case casefile.DomainAsset:
			add(Target{Name: a.Value, Kind: NameTarget, State: stateOf(sc, a.Value)})
		}
	}
	for i := range out {
		t := &out[i]
		for _, p := range ports {
			if p.Host != t.Name {
				continue
			}
			if p.IsOpen() {
				t.Open++
			}
			if p.SeenAt.After(t.LastScan) {
				t.LastScan = p.SeenAt
			}
		}
	}
	rank := func(t Target) int {
		return slices.Index([]string{InScope, NeedsReview, Excluded}, t.State)
	}
	slices.SortStableFunc(out, func(a, b Target) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return compareHosts(a.Name, b.Name)
	})
	return out
}

// compareHosts sorts addresses by number and names by letter.
func compareHosts(a, b string) int {
	x, err1 := scope.ParseAddr(a)
	y, err2 := scope.ParseAddr(b)
	switch {
	case err1 == nil && err2 == nil:
		return x.Compare(y)
	case err1 == nil:
		return -1
	case err2 == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func who(actor string) string {
	switch actor {
	case string(action.Operator):
		return "you"
	case string(action.Agent):
		return "the agent"
	}
	return "Rogue"
}

func jobView(a casefile.Action) Job {
	j := Job{
		ID: a.ID, Goal: a.Job, Title: action.Kind(a.Kind).Title(), Command: a.Command, Call: a.Kind == string(action.Call), By: who(a.Actor), State: strings.ReplaceAll(string(a.State), "_", " "),
		Reason: a.Reason, Started: a.StartedAt, Ended: a.EndedAt, Limit: a.TimeLimit, Host: a.ToolsHost,
		Running: a.State == casefile.StateRunning,
		Waiting: a.State == casefile.StateQueued || a.State == casefile.StateWaiting || a.State == casefile.StateHeld,
	}
	if a.Kind == OwnCommand || j.Title == "" {
		j.Title = "Command"
	}
	if j.Call {
		j.Title = callName(a.Command)
	}
	for _, t := range a.Targets {
		j.Reaches = append(j.Reaches, short(t.Target)+" "+t.Verdict)
	}
	if len(a.Targets) > 0 {
		j.About = short(a.Targets[0].Target)
	}
	return j
}

func evidenceView(e casefile.EvidenceLine, about string) Evidence {
	out := Evidence{
		Number: e.Number, ID: e.ID(), About: about, Command: e.Command, Host: e.Host, At: e.CreatedAt, Findings: e.Findings, Incomplete: e.Incomplete,
		Kind: string(e.Kind), By: who(e.Actor), Deleted: !e.DeletedAt.IsZero(),
	}
	switch {
	case e.Kind == casefile.Import:
		out.Title, out.About, out.By = "Imported scan", "from a file", "you"
	case e.ActionKind == OwnCommand:
		out.Title = "Command"
	case e.ActionKind == string(action.Call):
		out.Title = callName(e.Command)
	case e.ActionKind != "":
		out.Title = action.Kind(e.ActionKind).Title()
	default:
		out.Title = "Note"
	}
	if out.Deleted {
		out.DeletedBy, out.DeletedOn = who(e.DeletedBy), e.DeletedAt.Local().Format("2 Jan 2006")
	}
	return out
}

// Search finds evidence that holds these words, by its ID. The best match
// comes first.
func (w *Workspace) Search(ctx context.Context, text string) ([]string, error) {
	hits, err := w.e.Case().Search(ctx, text)
	var out []string
	for _, h := range hits {
		if h.Kind == "evidence" && !slices.Contains(out, h.Record) {
			out = append(out, h.Record)
		}
	}
	return out, err
}
