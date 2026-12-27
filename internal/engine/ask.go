package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// Ask is a request to do something, from a person or the agent.
type Ask struct {
	Actor     action.Actor
	Mode      action.Mode
	Kind      action.Kind
	Fields    map[string]string // for a built-in action
	Command   string            // for a Command
	TimeLimit time.Duration     // 0 for the usual limit
	Folder    string            // where files named in a command are
	Job, Step int64             // of the agent's plan, or 0
	// Agree sees the request right before it is saved. An error stops it, for
	// example because it is no longer what the operator was shown.
	Agree func(Proposal) error
}

// Proposal is an action that was checked and saved.
type Proposal struct {
	ID        int64
	Command   string
	Risk      action.Risk
	Answer    action.Answer
	Reason    string
	Confirm   string   // a question that needs its own yes
	Always    bool     // "always allow" is possible
	Reasons   []string // everything the scanner noticed
	Warnings  []string
	NotTested []netip.Addr
	Targets   []cmdscan.Reached
	Names     []string // what to type for TypeHost
	Estimate  time.Duration
	TimeLimit time.Duration
	Passwords []string // written out in the command. Never save or log these
	// Instead is the same scan without the excluded part, if this was refused
	// because of an exclusion. Nobody runs it unless the operator asks for it.
	Instead *Ask
}

// checked is everything known about a request at one moment.
type checked struct {
	Proposal
	request action.Request
	plan    *action.Plan // for a built-in action
	// leaveOut is what a refused scan of a range must not touch.
	leaveOut []string
	saved    string // the command as it may be written down
	grant    action.Grant
	rate     int
	raw      bool
	files    []cmdscan.File
	endsAt   time.Time
	enforced bool         // the gateway is expected to hold it to the scope
	allow    runner.Allow // what the gateway lets pass
}

// seen describes what an approval covers. When any of it changes, the operator
// is asked again.
func (c checked) seen() string {
	var b strings.Builder
	fmt.Fprintln(&b, c.Command, c.request.Verdict, c.Reason, c.Confirm, c.request.Effects)
	for _, t := range c.Targets {
		fmt.Fprintln(&b, t.Target, t.Verdict, t.Reason, c.request.Resolved[t.Host])
	}
	for _, f := range c.files {
		fmt.Fprintf(&b, "%s %x\n", f.Name, f.Content)
	}
	return b.String()
}

const hiddenPassword = "[hidden]"

// check works out what a request would reach and who must agree, using fresh
// name lookups.
func (e *Engine) check(ctx context.Context, ask Ask) (checked, error) {
	var out checked
	out.enforced, _ = e.Gateway()
	out.allow.Number = e.nextChange()
	rev, err := e.c.CurrentScope(ctx)
	if err != nil {
		return out, err
	}
	hosts, err := namesIn(ask, scope.Context{Entries: rev.Entries}, e.reader(ask.Folder))
	if err != nil {
		return out, err
	}
	last, err := e.c.LastLookups(ctx)
	if err != nil {
		return out, err
	}
	lookups, fresh := lookUp(ctx, e.resolver(), rev.Entries, last, hosts)
	if err := ctx.Err(); err != nil {
		return out, err
	}
	for name, l := range fresh {
		if err := e.c.SaveLookup(ctx, name, l); err != nil {
			return out, err
		}
	}
	sc := scope.Context{Entries: rev.Entries, Lookups: lookups, ToolsHost: e.hostAddresses()}

	out.allow.Scope = sc.Gateway()
	out.allow.Scope.OnlyVPN = e.onlyVPN()

	r := action.Request{Gateway: out.enforced, ForClient: rev.Terms.Permission == scope.Client, Actor: ask.Actor, Mode: ask.Mode, Kind: ask.Kind, Resolved: map[string][]netip.Addr{}}
	limit := ask.TimeLimit
	var scanned cmdscan.Result
	if ask.Kind == action.Command {
		s := cmdscan.Scan(ask.Command, cmdscan.Env{Scope: sc, ReadFile: e.reader(ask.Folder), Gateway: out.enforced})
		scanned = s
		r.Verdict, r.Effects, r.Programs, r.Text = s.Verdict, s.Effects, s.Programs, ask.Command
		out.Reasons, out.Warnings, out.NotTested, out.Targets, out.files = s.Reasons, s.Warnings, s.NotTested, s.Targets, s.Files
		out.Command, out.Passwords = ask.Command, s.Passwords
		if out.enforced { // without the gateway nothing can slow it
			out.rate = commandRate(s.Targets)
		}
		// Raw scans need the right to write their own packets. The gateway checks
		// each one, whoever wrote it.
		out.raw = out.enforced && slices.Contains(s.Programs, "nmap")
		if out.saved, err = hidePasswords(ask.Command, s.Passwords); err != nil {
			return out, err
		}
		if limit == 0 {
			limit = commandLimit
		}
	} else {
		plan, err := action.Build(ask.Kind, ask.Fields, e.setup(sc, ask.Folder))
		if err != nil {
			return out, err
		}
		out.plan, out.rate, out.files, out.Estimate = &plan, plan.Rate, plan.Files, plan.Estimate
		out.Command, out.saved = plan.Command(), plan.Command()
		out.Warnings = slices.Clone(plan.Notes)
		r.Fields, r.Effects = plan.Fields, plan.Effects
		for _, t := range plan.Targets {
			d := sc.Check(t)
			out.Targets = append(out.Targets, cmdscan.Reached{Target: t, Decision: d})
			out.Warnings, out.NotTested = append(out.Warnings, d.Warnings...), append(out.NotTested, d.NotTested...)
			if d.Verdict != scope.InScope {
				out.Reasons = append(out.Reasons, d.Reason)
			}
			r.Verdict = max(r.Verdict, d.Verdict)
			if _, can := plan.Fields["without"]; can && d.Verdict == scope.Refused && t.Addrs != nil {
				out.leaveOut = sc.LeaveOut(t.Addrs)
			}
		}
		if limit == 0 {
			limit = plan.TimeLimit
		}
	}
	for _, t := range out.Targets {
		r.Targets = append(r.Targets, t.Target)
		if t.Host != "" {
			r.Resolved[t.Host] = lookups[t.Host].Addrs
		}
		if out.enforced && t.Addrs != nil && slices.ContainsFunc(loopback, t.Addrs.Overlaps) {
			r.Verdict = scope.Refused
			out.Reasons = slices.Insert(out.Reasons, 0, fmt.Sprintf("%s means the tool's own private network, not this computer. Use this computer's network address, added to the scope on its own", t.Addrs))
		}
		if t.Verdict != scope.InScope && !slices.Contains(out.Names, t.Target.String()) {
			out.Names = append(out.Names, t.Target.String())
		}
	}
	if len(out.Reasons) > 0 {
		r.Why = out.Reasons[0]
	}
	now := e.opts.Now()
	out.endsAt, r.NotNow = rev.Terms.Allowed(now)
	if !out.endsAt.IsZero() && r.NotNow == nil {
		if left := out.endsAt.Sub(now); left < limit {
			out.Warnings = append(out.Warnings, fmt.Sprintf("the time allowed for testing ends in %s, and this is stopped then", left.Round(time.Minute)))
			limit = left
		}
	}
	if err := e.answers(ctx, &r, now); err != nil {
		return out, err
	}
	if ask.Actor == action.Agent {
		if r.SaidNo, r.Interrupted, err = e.c.Before(ctx, string(ask.Kind), out.saved); err != nil {
			return out, err
		}
	}
	if ask.Actor == action.Agent && ask.Mode == action.Autonomous {
		known, err := e.known(ctx, sc)
		if err != nil {
			return out, err
		}
		left, err := e.alone(ctx, ask, &r, known, scanned)
		if err != nil {
			return out, err
		}
		if left > 0 { // the tools host stops it then, even if Rogue cannot
			limit = min(limit, left)
		}
	}
	if e.vpnHolds() {
		out.Warnings = append(out.Warnings, "the VPN is not connected, so this waits until it is")
	}
	d := action.Decide(r)
	allowed, err := e.Unprotected(ctx)
	if err != nil {
		return out, err
	}
	if !out.enforced && !allowed && d.Answer != action.Refuse && d.Answer != action.Suggest && // a suggestion runs nothing
		r.Risk() != action.Passive {
		d = action.Decision{Answer: action.Refuse, Reason: "the network gateway is not running here (" + e.whyNoGateway() + "), and the operator has not allowed tools to run without it"}
	}
	out.request, out.TimeLimit = r, limit
	out.Risk, out.Answer, out.Reason, out.Confirm = r.Risk(), d.Answer, d.Reason, d.Confirm
	if out.plan != nil && d.Answer == action.Ask {
		out.grant, out.Always = r.Allowance(out.plan.Limits)
	}
	return out, nil
}

// commandRate is how many packets a second a typed command may send: as many to
// each target as a built-in scan. One that is unclear counts as one target.
func commandRate(targets []cmdscan.Reached) int {
	var count uint64
	for _, t := range targets {
		if t.Addrs != nil {
			count += min(scope.Size(t.Addrs), allRates)
		} else {
			count++
		}
	}
	return int(min(max(count, 1)*targetRate, allRates))
}

// loopback is a computer's own address for itself. Inside the gateway each tool
// has a private network, so there it never means the tools host.
var loopback = []scope.Range{
	{First: netip.MustParseAddr("127.0.0.0"), Last: netip.MustParseAddr("127.255.255.255")},
	scope.Single(netip.IPv6Loopback()),
}

func (e *Engine) whyNoGateway() string {
	_, why := e.Gateway()
	return why
}

// answers adds what the operator said earlier.
func (e *Engine) answers(ctx context.Context, r *action.Request, now time.Time) error {
	declines, err1 := e.c.Declines(ctx)
	grants, err2 := e.c.Allowances(ctx, now)
	for _, d := range declines {
		r.Declined = append(r.Declined, action.Decline{Kind: action.Kind(d.Kind), Target: d.Target, Via: d.Via})
	}
	for _, g := range grants {
		r.Grants = append(r.Grants, action.Grant{Kind: action.Kind(g.Kind), Target: g.Target, Fields: g.Fields, Limits: g.Limits})
	}
	return errors.Join(err1, err2)
}

func (e *Engine) setup(sc scope.Context, folder string) action.Setup {
	return action.Setup{Scope: sc, OS: e.opts.OS, RawSockets: e.opts.OS == "linux", Templates: e.opts.Templates, ReadFile: e.reader(folder)}
}

const maxRead = 2 << 20

// reader reads a file the operator named, from the folder they are in.
func (e *Engine) reader(folder string) func(string) ([]byte, error) {
	if folder == "" {
		return nil
	}
	return func(name string) ([]byte, error) {
		if !filepath.IsAbs(name) {
			name = filepath.Join(folder, name)
		}
		fi, err := os.Stat(name)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, errors.New("this is not a file")
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, maxRead))
	}
}

// namesIn lists the names a request would reach, so that they can be looked up.
func namesIn(ask Ask, sc scope.Context, read func(string) ([]byte, error)) ([]string, error) {
	var out []string
	if ask.Kind == action.Command {
		for _, t := range cmdscan.Scan(ask.Command, cmdscan.Env{Scope: sc, ReadFile: read}).Targets {
			out = append(out, t.Host)
		}
		return slices.DeleteFunc(out, func(h string) bool { return h == "" }), nil
	}
	if !ask.Kind.BuiltIn() {
		return nil, fmt.Errorf("%q is not something the engine can run", ask.Kind)
	}
	for name, value := range ask.Fields {
		if strings.Contains(value, "{{cred") {
			return nil, errors.New("a built-in action takes no credentials. Write a command instead")
		}
		switch name {
		case "target", "name":
			if _, err := scope.ParseAddr(strings.TrimSpace(value)); err != nil {
				if h, err := scope.ParseHost(strings.TrimSpace(value)); err == nil {
					out = append(out, h)
				}
			}
		case "url":
			if t, _, err := cmdscan.WebAddress(strings.TrimSpace(value)); err == nil && t.Host != "" {
				out = append(out, t.Host)
			}
		}
	}
	return out, nil
}

// hidePasswords makes the copy of a command that may be saved.
func hidePasswords(command string, passwords []string) (string, error) {
	out := command
	for _, p := range passwords {
		if !strings.Contains(out, p) {
			return "", fmt.Errorf("this command holds a password that Rogue could not hide in its log. Write it as %s", redact.Placeholder("name"))
		}
		out = strings.ReplaceAll(out, p, hiddenPassword)
	}
	return out, nil
}

// Preview checks a request without saving or starting anything.
func (e *Engine) Preview(ctx context.Context, ask Ask) (Proposal, error) {
	c, err := e.check(ctx, ask)
	if err != nil || c.Answer != action.Refuse || len(c.leaveOut) == 0 {
		return c.Proposal, err
	}
	other := ask
	other.Fields = maps.Clone(ask.Fields)
	other.Fields["without"] = strings.Join(c.leaveOut, ",")
	if o, err := e.check(ctx, other); err == nil && o.Answer != action.Refuse && o.Answer != action.TypeHost {
		c.Instead = &other
	}
	return c.Proposal, nil
}

// Propose checks a request and saves it as an action. If nobody needs to be
// asked, it starts as soon as there is room.
func (e *Engine) Propose(ctx context.Context, ask Ask) (Proposal, error) {
	c, err := e.check(ctx, ask)
	if err != nil {
		return Proposal{}, err
	}
	if question, err := e.HostQuestion(ctx); err != nil {
		return Proposal{}, err
	} else if question != "" && c.Answer != action.Refuse && c.Answer != action.Suggest {
		return Proposal{}, ErrHostNotAgreed
	}
	if ask.Agree != nil {
		if err := ask.Agree(c.Proposal); err != nil {
			return Proposal{}, err
		}
	}
	state := map[action.Answer]casefile.State{
		action.Run: casefile.StateQueued, action.Ask: casefile.StateWaiting, action.TypeHost: casefile.StateWaiting,
		action.Suggest: casefile.StateProposed, action.Skip: casefile.StateSkipped,
	}[c.Answer]
	if state == "" {
		state = casefile.StateRefused // also on hold: the agent asks again once it may go on
	}
	if ask.Actor == operator && c.Answer != action.Refuse {
		// Asking for it is how the operator takes back an earlier no.
		for _, d := range c.request.DeclinedBefore() {
			if err := e.c.ClearDecline(ctx, string(operator), casefile.Decline{Kind: string(d.Kind), Target: d.Target, Via: d.Via}); err != nil {
				return Proposal{}, err
			}
		}
	}
	n := casefile.NewAction{
		Actor: string(ask.Actor), Kind: string(ask.Kind), Command: c.saved, ToolsHost: e.toolsHost(),
		Risk: string(c.Risk), State: state, Reason: c.Reason, TimeLimit: c.TimeLimit, Job: ask.Job, Step: ask.Step,
	}
	if c.plan != nil {
		n.Fields = c.plan.Fields
	}
	for _, t := range c.Targets {
		n.Targets = append(n.Targets, casefile.ActionTarget{Target: t.Target.String(), Verdict: t.Verdict.String()})
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return Proposal{}, errClosing
	}
	if c.ID, err = e.c.AddAction(ctx, n); err != nil {
		e.mu.Unlock()
		return Proposal{}, err
	}
	switch state {
	case casefile.StateQueued, casefile.StateWaiting:
		e.jobs[c.ID] = &job{
			id: c.ID, ask: ask, command: c.Command, seen: c.seen(), rate: c.rate,
			need: c.Answer, confirm: c.Confirm, names: c.Names, request: c.request, done: make(chan struct{}),
			grant: c.grant, always: c.Always,
		}
		if state == casefile.StateQueued {
			e.queue = append(e.queue, c.ID)
		}
	}
	e.mu.Unlock()
	e.emit(Event{Action: c.ID, State: state, Reason: c.Reason})
	e.startNext()
	return c.Proposal, nil
}

// ErrWrongHost means the typed name is not the one that needs approving.
var ErrWrongHost = errors.New("that is not the host this action would reach")

// ErrNotConfirmed means Proposal.Confirm was not answered.
var ErrNotConfirmed = errors.New("the warning needs its own yes first")

// Approve lets a waiting action run once. For a host outside the scope, typed
// must be its name. Confirmed says that the operator answered yes to
// Proposal.Confirm, if there was one.
func (e *Engine) Approve(ctx context.Context, id int64, typed string, confirmed bool) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	if j.need == action.TypeHost && !slices.Equal(j.names, strings.Fields(typed)) {
		e.mu.Unlock()
		return ErrWrongHost
	}
	if j.confirm != "" && !confirmed {
		e.mu.Unlock()
		return ErrNotConfirmed
	}
	if err := e.c.Answer(ctx, string(operator), id, true, nil); err != nil {
		e.mu.Unlock()
		return err
	}
	j.approved = true
	e.queue = append(e.queue, id)
	e.mu.Unlock()
	e.emit(Event{Action: id, State: casefile.StateQueued})
	e.startNext()
	return nil
}

// ApproveAlways lets a waiting action run, and the same action again for a day
// without asking.
func (e *Engine) ApproveAlways(ctx context.Context, id int64) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved || !j.always {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	if j.confirm != "" {
		e.mu.Unlock()
		return ErrNotConfirmed
	}
	g := j.grant
	e.mu.Unlock()
	if err := e.c.AlwaysAllow(ctx, string(operator), casefile.Allowance{Kind: string(g.Kind), Target: g.Target, Fields: g.Fields, Limits: g.Limits}); err != nil {
		return err
	}
	return e.Approve(ctx, id, "", false)
}

// Replace runs the operator's own version of a step the agent asked for. The
// agent's step ends without running, and Replaced leads to the new one.
func (e *Engine) Replace(ctx context.Context, id int64, ask Ask) (Proposal, error) {
	e.mu.Lock()
	j := e.jobs[id]
	waiting := j != nil && !j.running && !j.approved && j.ask.Actor == action.Agent
	e.mu.Unlock()
	if !waiting {
		return Proposal{}, casefile.ErrWrongState
	}
	ask.Actor = operator
	p, err := e.Propose(ctx, ask)
	if err != nil || p.Answer == action.Refuse {
		return p, err
	}
	e.mu.Lock()
	e.replaced[id] = p.ID
	e.mu.Unlock()
	return p, e.drop(ctx, id, casefile.StateCancelled, "the operator ran their own version of it")
}

// Undecided reports whether an action still waits for the operator's answer.
func (e *Engine) Undecided(id int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	j := e.jobs[id]
	return j != nil && !j.running && !j.approved && (j.need == action.Ask || j.need == action.TypeHost)
}

// Replaced is the action that the operator ran instead of this one, or 0.
func (e *Engine) Replaced(id int64) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.replaced[id]
}

// Decline records a no. The agent may not try the same thing again.
func (e *Engine) Decline(ctx context.Context, id int64) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	var declines []casefile.Decline
	if j.ask.Actor == action.Agent {
		for _, d := range action.DeclinesFrom(j.request) {
			declines = append(declines, casefile.Decline{Kind: string(d.Kind), Target: d.Target, Via: d.Via})
		}
	}
	err := e.c.Answer(ctx, string(operator), id, false, declines)
	if err == nil {
		delete(e.jobs, id)
		close(j.done)
	}
	e.mu.Unlock()
	if err == nil {
		e.emit(Event{Action: id, State: casefile.StateDeclined})
	}
	return err
}
