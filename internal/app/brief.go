package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/providers"
)

const (
	briefSetting = "brief_draft"
	seenSetting  = "away_seen" // the results the operator has looked at
)

// TargetRate is how many packets a second each target gets at most.
const TargetRate = engine.TargetRate

// ErrScopeMoved means the scope is not the one a brief was approved for.
var ErrScopeMoved = casefile.ErrScopeMoved

// What a brief can allow, one line each.
const (
	AllowScan      = "scan"
	AllowPages     = "pages"
	AllowIssues    = "issues"
	AllowCommands  = "commands"
	AllowPasswords = "passwords"
	AllowExploits  = "exploits"
	AllowEvidence  = "evidence"
)

// Allowances are the choices of a brief, in the order people see them.
var Allowances = []Choice{
	{AllowScan, "Scan ports and services", ""},
	{AllowPages, "Discover pages and folders", ""},
	{AllowIssues, "Check for known issues", ""},
	{AllowCommands, "Write its own commands", "Rogue can’t always tell what they do"},
	{AllowPasswords, "Password guessing: allowed if the agent finds it useful", ""},
	{AllowExploits, "Exploit weaknesses to prove them", ""},
	{AllowEvidence, "Read this job’s evidence", "secrets stay hidden"},
}

var allowedKinds = map[string][]action.Kind{
	AllowScan:   {action.FindHosts, action.DNSLookup, action.ServiceScan, action.FullPortScan, action.UDPScan},
	AllowPages:  {action.WebFingerprint, action.PageCheck, action.ContentDiscovery},
	AllowIssues: {action.KnownIssues},
}

// BriefDraft holds the answers for work that nobody watches. Saving one starts
// nothing.
type BriefDraft struct {
	Step    string        `json:"step"`
	Goal    string        `json:"goal"`
	Time    time.Duration `json:"time"`
	Dollars float64       `json:"dollars"`
	Tokens  int64         `json:"tokens"` // counts while the price is not known
	Allowed []string      `json:"allowed"`
	MayLock bool          `json:"may_lock"` // the client allows locked accounts
}

// Allows reports whether one of the Allowances is on.
func (d BriefDraft) Allows(what string) bool { return slices.Contains(d.Allowed, what) }

// Allow turns one of the Allowances on or off. Password guessing needs its own
// answer each time it is switched on.
func (d *BriefDraft) Allow(what string, yes bool) {
	d.Allowed = slices.DeleteFunc(slices.Clone(d.Allowed), func(s string) bool { return s == what })
	if yes {
		d.Allowed = append(d.Allowed, what)
	}
	if what == AllowPasswords {
		d.MayLock = false
	}
}

func newBrief(u BriefUsual) BriefDraft {
	return BriefDraft{Time: u.Time, Dollars: u.Dollars, Tokens: providers.DefaultJobTokens, Allowed: []string{AllowScan, AllowPages, AllowIssues, AllowCommands, AllowEvidence}}
}

// BriefDraft returns the unfinished brief, or a new one.
func (w *Workspace) BriefDraft(ctx context.Context) (BriefDraft, error) {
	u, err := w.BriefUsual(ctx)
	if err != nil {
		return newBrief(u), err
	}
	text, err := w.e.Case().Setting(ctx, briefSetting)
	if err != nil || text == "" {
		return newBrief(u), err
	}
	d := BriefDraft{}
	if err := json.Unmarshal([]byte(text), &d); err != nil {
		return newBrief(u), nil //nolint:nilerr // a broken draft is worth less than a new one
	}
	return d, nil
}

// KeepBriefDraft saves the answers so far.
func (w *Workspace) KeepBriefDraft(ctx context.Context, d BriefDraft) error {
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return w.e.Case().SetSetting(ctx, operator, briefSetting, string(b))
}

// BriefOf is the brief of a goal, to look at or change.
func BriefOf(g Goal) BriefDraft {
	d := BriefDraft{Goal: g.Goal, Time: g.Limits.Time, Dollars: g.Limits.Dollars, Tokens: g.Limits.Tokens}
	if g.Brief == nil {
		return d
	}
	for _, c := range Allowances {
		kinds := allowedKinds[c.Value]
		on := map[string]bool{AllowCommands: g.Brief.Commands, AllowPasswords: g.Brief.Passwords, AllowExploits: g.Brief.Exploits, AllowEvidence: g.Brief.Evidence}[c.Value]
		if on || len(kinds) > 0 && slices.Contains(g.Brief.Kinds, string(kinds[0])) {
			d.Allowed = append(d.Allowed, c.Value)
		}
	}
	d.MayLock = g.Brief.MayLock
	return d
}

// terms turns the answers into what is approved. Seen is the version of the
// scope that was on the screen.
func (d BriefDraft) terms(seen int64, priced bool) (casefile.Brief, casefile.Limits) {
	b := casefile.Brief{Revision: seen, Rate: TargetRate, Commands: d.Allows(AllowCommands), Passwords: d.Allows(AllowPasswords), MayLock: d.MayLock,
		Exploits: d.Allows(AllowExploits), Evidence: d.Allows(AllowEvidence)}
	for _, c := range Allowances {
		if d.Allows(c.Value) {
			for _, k := range allowedKinds[c.Value] {
				b.Kinds = append(b.Kinds, string(k))
			}
		}
	}
	l := casefile.Limits{Time: d.Time}
	if priced {
		l.Dollars = d.Dollars
	} else {
		l.Tokens = d.Tokens
	}
	return b, l
}

// MayWorkAlone says why no agent can work alone with the tools of this
// workspace, or nil.
func (w *Workspace) MayWorkAlone() error {
	if on, why := w.e.Gateway(); !on {
		return fmt.Errorf("nothing works alone without Rogue’s firewall, and here %s", why)
	}
	return nil
}

// StartBrief approves a brief and lets the agent write its plan. It takes the
// place of a goal that is still open.
func (w *Workspace) StartBrief(ctx context.Context, d BriefDraft, seen int64) error {
	if strings.TrimSpace(d.Goal) == "" {
		return errors.New("a brief needs a goal")
	}
	p, err := w.chosenAI()
	if err != nil {
		return err
	}
	if err := w.e.CanWorkAlone(); err != nil {
		return err
	}
	if now, err := w.e.Case().CurrentScope(ctx); err != nil {
		return err
	} else if now.Number != seen {
		return ErrScopeMoved
	}
	if err := w.agent.EndGoal(ctx); err != nil {
		return err
	}
	if w.Mode() != Autonomous {
		if err := w.SetMode(ctx, Autonomous); err != nil {
			return err
		}
	}
	b, l := d.terms(seen, p.Priced)
	if err := w.told(w.agent.SetBrief(ctx, "", d.Goal, b, l)); err != nil {
		return err
	}
	return w.e.Case().SetSetting(ctx, operator, briefSetting, "")
}

// ChangeBrief gives the goal other limits, or approves them for a scope that
// changed. The agent stands still after that.
func (w *Workspace) ChangeBrief(ctx context.Context, d BriefDraft, seen int64) error {
	p, err := w.chosenAI()
	if err != nil {
		return err
	}
	b, l := d.terms(seen, p.Priced)
	if g, err := w.goal(ctx); err != nil {
		return err
	} else if g != nil {
		switch u := g.Used; {
		case u.Time >= l.Time:
			return fmt.Errorf("it worked %s already. Give it more than that", hoursText(u.Time))
		case l.Dollars > 0 && u.Dollars >= l.Dollars:
			return fmt.Errorf("it used $%.2f already. Give it more than that", u.Dollars)
		case l.Tokens > 0 && u.Tokens >= l.Tokens:
			return fmt.Errorf("it used %s tokens already. Give it more than that", Commas(u.Tokens))
		}
	}
	return w.told(w.agent.ChangeBrief(ctx, b, l))
}

// Hours reads how long something may take, as someone types it.
func Hours(s string) (time.Duration, error) {
	s = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), " ", "")
	d, err := time.ParseDuration(s)
	if n, err2 := strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64); err2 == nil {
		d, err = time.Duration(n*float64(time.Hour)), nil
	}
	if err != nil || d < time.Minute || d > 7*24*time.Hour {
		return 0, errors.New("type a time such as 6 hours as 6, or 90m. A week is the most")
	}
	return d.Round(time.Minute), nil
}

func hoursText(d time.Duration) string {
	d = d.Round(time.Minute)
	return fmt.Sprintf("%dh %02dm", int(d.Hours()), int(d.Minutes())%60)
}

// StopAll stops the agent and everything that runs or waits.
func (w *Workspace) StopAll(ctx context.Context) error {
	err := w.PauseAgent(ctx)
	for _, id := range w.e.Working() {
		err = errors.Join(err, w.Stop(ctx, id))
	}
	return err
}

// Away is what an agent did while nobody watched.
type Away struct {
	Findings []Finding // to review
	Services []Port    // that nobody saw before
	Skipped  []Job     // for the operator to decide
	Blocked  []Job     // that the gateway kept from reaching something
}

// away collects that for a goal with a brief.
func (s *Snapshot) away(skipped []Job) *Away {
	g := s.Work
	if g == nil || g.Brief == nil || g.ApprovedAt.IsZero() {
		return nil
	}
	a := &Away{Skipped: skipped}
	const agent = "the agent"
	for _, f := range s.Findings {
		if f.State == 0 && !f.Discarded && f.By == agent && len(f.Changes) > 0 && !f.Changes[0].At.Before(g.ApprovedAt) {
			a.Findings = append(a.Findings, f)
		}
	}
	by := map[string]string{}
	for _, e := range s.Evidence {
		by[e.ID] = e.By
	}
	for _, p := range s.Ports {
		if p.IsOpen() && !p.FirstSeen.Before(g.ApprovedAt) && by[p.FirstIn] == agent {
			a.Services = append(a.Services, p)
		}
	}
	for _, j := range s.Jobs {
		if j.Goal == g.ID && len(j.Blocked) > 0 {
			a.Blocked = append(a.Blocked, j)
		}
	}
	return a
}

// resultOf names the results of a goal as they are now.
func resultOf(g *Goal) string { return fmt.Sprint(g.ID, " ", g.State, " ", g.Used.Time) }

// Unseen reports whether a goal stopped working while nobody looked.
func (w *Workspace) Unseen(ctx context.Context, s *Snapshot) (bool, error) {
	if s.Away == nil || s.Work.State == casefile.JobRunning {
		return false, nil
	}
	seen, err := w.e.Case().Setting(ctx, seenSetting)
	return seen != resultOf(s.Work), err
}

// Seen remembers that the operator looked at the results.
func (w *Workspace) Seen(ctx context.Context, s *Snapshot) error {
	if s.Away == nil {
		return nil
	}
	return w.e.Case().SetSetting(ctx, operator, seenSetting, resultOf(s.Work))
}

// BriefFacts is what the questions of a brief need to know.
type BriefFacts struct {
	Priced            bool
	Month, MonthLimit float64
	NoIssues          string // why known issues cannot be checked here, or ""
}

// BriefFacts reads them.
func (w *Workspace) BriefFacts(ctx context.Context) (BriefFacts, error) {
	p, err1 := w.chosenAI()
	month, _, err2 := w.a.Spent()
	missing, err3 := w.e.Missing(ctx)
	return BriefFacts{p.Priced, month, p.MonthLimit, missing[action.KnownIssues]}, errors.Join(err1, err2, err3)
}
