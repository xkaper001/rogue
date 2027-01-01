package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/method"
	"github.com/xkaper001/rogue/internal/scope"
)

// mostEvents keeps a very long log from filling the memory of the screens.
const mostEvents = 10_000

// The kinds of event that a screen treats in its own way.
const (
	ScanEvent    = "scan"
	NoteEvent    = "note"
	FindingEvent = "finding"
	FixedEvent   = "fixed"
)

// Event is one line of the timeline.
type Event struct {
	ID             int64
	At             time.Time
	Kind, Text, By string
	Ref            string // the finding or the evidence it is about, or ""
	Evidence       int64
	Finding        int64
	Changed        bool // it is a scan that saw something else than the one before
}

// Timeline is what happened in a workspace, newest first.
type Timeline struct {
	Events []Event
	Cut    bool // there is more in the log
	scans  []casefile.Scan
	titles map[string]string // of the evidence
}

// Timeline reads what happened. It is not a part of the snapshot, because it
// reads the whole log.
func (w *Workspace) Timeline(ctx context.Context) (*Timeline, error) {
	c := w.e.Case()
	h, err := w.e.Hider(ctx, nil)
	if err != nil {
		return nil, err
	}
	entries, err1 := c.History(ctx, mostEvents+1)
	evidence, err2 := c.EvidenceList(ctx)
	findings, err3 := c.Findings(ctx)
	scopes, err4 := c.Scopes(ctx)
	notes, err5 := c.NoteTexts(ctx)
	decided, err6 := c.Decided(ctx)
	scans, err7 := c.Scans(ctx)
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7); err != nil {
		return nil, err
	}
	t := &Timeline{scans: scans, titles: map[string]string{}, Cut: len(entries) > mostEvents}
	entries = entries[:min(len(entries), mostEvents)]
	b := teller{t: t, c: c, ctx: ctx, evidence: map[string]casefile.EvidenceLine{}, made: map[int64][]string{}, titles: map[string]string{},
		scopes: scopes, notes: notes, decided: decided, ended: map[int64]bool{}}
	for _, e := range evidence {
		b.evidence[e.ID()] = e
		b.made[e.Action] = append(b.made[e.Action], e.ID())
	}
	for _, f := range findings {
		b.titles[f.ID()] = f.Title
	}
	for _, e := range entries {
		if isEnd(e.Event) {
			b.ended[e.Number("action")] = true
		}
	}
	for _, e := range slices.Backward(entries) { // oldest first, to know what was before
		ev, ok := b.tell(e)
		if b.err != nil {
			return nil, b.err
		}
		if ok {
			ev.ID, ev.At, ev.By = e.ID, e.At, cmp.Or(ev.By, who(e.Actor))
			ev.Text, _ = h.Hide(ev.Text)
			t.Events = append(t.Events, ev)
		}
	}
	slices.Reverse(t.Events)
	return t, nil
}

func isEnd(event string) bool {
	return slices.Contains([]string{"action_done", "action_failed", "action_refused", "action_declined", "action_skipped", "action_interrupted", "action_cancelled"}, event)
}

// teller turns entries of the log into words.
type teller struct {
	ctx      context.Context
	c        *casefile.Case
	t        *Timeline
	evidence map[string]casefile.EvidenceLine
	made     map[int64][]string // the evidence of each action, newest first
	titles   map[string]string
	scopes   []casefile.Revision
	notes    map[string]string
	decided  map[int64]casefile.Association
	ended    map[int64]bool
	mode     string
	err      error
}

func (b *teller) tell(e casefile.Entry) (Event, bool) {
	switch {
	case isEnd(e.Event):
		return b.action(e)
	case e.Event == "evidence_saved":
		return b.saved(e)
	case e.Event == "finding_changed":
		id, change := e.Text("finding"), e.Text("change")
		ev := Event{Kind: FindingEvent, Ref: id, Finding: number(id), Text: b.titles[id]}
		if strings.HasPrefix(change, "fixed") {
			ev.Kind = FixedEvent
		} else if change != "written" {
			ev.Text += ", " + change
		}
		return ev, true
	case e.Event == "setting_changed":
		return b.setting(e)
	}
	ev, ok := b.plain(e)
	return ev, ok
}

// action is one line for the action and its evidence.
func (b *teller) action(e casefile.Entry) (Event, bool) {
	a, err := b.c.Action(b.ctx, e.Number("action"))
	if err != nil {
		b.err = err
		return Event{}, false
	}
	j := jobView(a)
	ev := Event{Kind: "action", By: j.By, Text: j.Title}
	if a.Kind == OwnCommand {
		ev.Text = j.Command
	} else if j.About != "" {
		ev.Text += on(action.Kind(a.Kind)) + j.About
	}
	ids := b.made[a.ID]
	if len(ids) > 0 {
		ev.Ref, ev.Evidence, ev.Kind = ids[0], number(ids[0]), "evidence"
		b.t.titles[ids[0]] = ev.Text
	}
	if state := strings.TrimPrefix(e.Event, "action_"); state != "done" {
		ev.Kind = "action"
		ev.Text += ", " + state
		if reason := e.Text("reason"); reason != "" {
			ev.Text += ": " + reason
		}
	}
	if isScan(a.Kind) {
		ev.Kind = ScanEvent
	}
	b.scan(&ev)
	return ev, true
}

func on(k action.Kind) string {
	switch k {
	case action.DNSLookup:
		return " for "
	case action.WebFingerprint, action.PageCheck, action.ContentDiscovery, action.KnownIssues:
		return " on "
	}
	return " of "
}

func isScan(kind string) bool {
	switch action.Kind(kind) {
	case action.FindHosts, action.ServiceScan, action.FullPortScan, action.UDPScan:
		return true
	}
	return false
}

// scan adds what a scan saw differently.
func (b *teller) scan(ev *Event) {
	if ev.Ref == "" {
		return
	}
	count := map[string]int{}
	for _, c := range b.t.Compare(ev.Evidence, 0) {
		for _, p := range c.Ports {
			count[p.What]++
			ev.Changed = ev.Changed || p.What != SamePort
		}
	}
	for _, x := range [][3]string{{NewPort, "new service", "new services"}, {DifferentPort, "changed", "changed"}, {MissingPort, "not seen this time", "not seen this time"}} {
		switch n := count[x[0]]; {
		case n == 1:
			ev.Text += ", 1 " + x[1]
		case n > 1:
			ev.Text += ", " + strconv.Itoa(n) + " " + x[2]
		}
	}
}

func (b *teller) saved(e casefile.Entry) (Event, bool) {
	x := b.evidence[e.Text("evidence")]
	if x.Action != 0 && b.ended[x.Action] {
		return Event{}, false // the action has a line
	}
	ev := Event{Kind: "evidence", Ref: x.ID(), Evidence: x.Number, Text: evidenceView(x, "").Title, By: who(cmp.Or(x.Actor, e.Actor))}
	switch {
	case !x.DeletedAt.IsZero():
		ev.Text += ", deleted since"
	case x.Kind == casefile.Note:
		ev.Text = strings.Join(strings.Fields(b.notes[x.ID()]), " ")
	case x.Kind == casefile.Screenshot:
		ev.Text = "Screenshot"
	case x.Kind == casefile.Import:
		ev.By = "you"
	}
	switch x.Kind {
	case casefile.Note:
		ev.Kind = NoteEvent
	case casefile.Import:
		ev.Kind = ScanEvent
		if hosts := b.t.hosts(x.ID()); len(hosts) == 1 {
			ev.Text += " of " + hosts[0]
		} else if len(hosts) > 1 {
			ev.Text += " of " + strconv.Itoa(len(hosts)) + " hosts"
		}
		b.t.titles[x.ID()] = ev.Text
		b.scan(&ev)
	}
	return ev, true
}

func (b *teller) setting(e casefile.Entry) (Event, bool) {
	value := e.Text("value")
	switch e.Text("name") {
	case modeSetting:
		was := b.mode
		value = modeThen(value)
		b.mode = value
		if was == "" { // until then it is the mode a workspace begins with
			return Event{Kind: "mode", Text: "Changed to " + value}, true
		}
		return Event{Kind: "mode", Text: "Changed from " + was + " to " + value}, was != value
	case GoalSetting:
		return Event{Kind: "workspace", Text: "Goal: " + value}, value != ""
	case engine.HostSetting:
		return Event{Kind: "workspace", Text: "Tools run on " + cmp.Or(value, casefile.ThisComputer)}, true
	case engine.UnprotectedSetting:
		return Event{Kind: "workspace", Text: "Allowed tools to run without the gateway"}, value == "yes"
	}
	return Event{}, false // the rest are for Rogue's own use
}

// plain holds the entries that are one sentence.
func (b *teller) plain(e casefile.Entry) (Event, bool) {
	say := func(kind, text string) (Event, bool) { return Event{Kind: kind, Text: text}, true }
	because := func(text string) string {
		if r := e.Text("reason"); r != "" {
			text += ": " + r
		}
		return text
	}
	address := func() string {
		a, ok := b.decided[e.Number("association")]
		if !ok {
			return "An address"
		}
		return a.Address + ", from " + a.Name
	}
	switch e.Event {
	case "evidence_deleted":
		id := e.Text("evidence")
		return Event{Kind: "deleted", Ref: id, Evidence: number(id), Text: because("Deleted the content of " + id)}, true
	case "scope_saved":
		return say("scope", b.scopeChange(e.Number("revision")))
	case "address_allowed":
		return say("scope", address()+", is covered by the permission")
	case "address_excluded":
		return say("scope", address()+", must not be touched")
	case "goal_added":
		return say("goal", "Goal: "+e.Text("goal"))
	case "goal_done":
		return say("goal", because("Goal done"))
	case "goal_stopped":
		return say("goal", because("Goal ended"))
	case "plan_approved":
		return say("goal", "Approved the plan")
	case "brief_approved":
		return say("goal", "Approved a brief for the agent")
	case "credential_added":
		return say("password", "Added the credential "+e.Text("name"))
	case "credential_removed":
		return say("password", "Removed the credential "+e.Text("name"))
	case "always_allowed":
		return say("allowed", "Always allow "+action.Kind(e.Text("kind")).Title()+" on "+e.Text("target")+", for a day")
	case "always_allowed_cleared":
		return say("allowed", "Took back every “always allow”")
	case "checklist_done", "checklist_skipped", "checklist_open":
		item, _ := method.Find(e.Text("item"))
		does := map[string]string{"checklist_done": "Ticked", "checklist_skipped": "Skipped", "checklist_open": "Took back"}[e.Event]
		return say("checklist", because(does+" “"+cmp.Or(item.Title, e.Text("item"))+"” for "+e.Text("target")))
	case "report_saved":
		return say("report", "Wrote version "+strconv.FormatInt(e.Number("version"), 10)+" of the report")
	case "exported":
		text := "Exported " + exportWords(e.Text("what")) + " as " + e.Text("file")
		if hidden, _ := e.Details["hidden"].(bool); !hidden {
			text += ", WITH passwords and keys"
		}
		return say("export", text)
	case "ai_sharing":
		if yes, _ := e.Details["shared"].(bool); !yes {
			return Event{}, false
		}
		return say("shared", "Let the AI read "+e.Text("what"))
	case "proxy_traffic":
		return b.traffic(e)
	case "chat_deleted":
		return say("chat", "Deleted a chat")
	}
	return say("other", sentenceOf(strings.ReplaceAll(e.Event, "_", " ")))
}

// modeThen names a saved mode. One that had another name keeps it beside the
// new one, so that the history still says what was chosen.
func modeThen(saved string) string {
	if now, ok := before[saved]; ok {
		return now + " (then called " + saved + ")"
	}
	return saved
}

func sentenceOf(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// scopeChange says what a version of the scope has that the one before had not.
func (b *teller) scopeChange(revision int64) string {
	at := slices.IndexFunc(b.scopes, func(r casefile.Revision) bool { return r.Number == revision })
	if at < 0 {
		return "Changed the scope"
	}
	now, was := b.scopes[at].Entries, []scope.Entry(nil)
	if at+1 < len(b.scopes) {
		was = b.scopes[at+1].Entries
	}
	in := func(list []scope.Entry, e scope.Entry) bool {
		return slices.ContainsFunc(list, func(o scope.Entry) bool { return o.Value == e.Value && o.Rule == e.Rule && o.Covers == e.Covers })
	}
	var parts []string
	for _, e := range now {
		if in(was, e) {
			continue
		}
		if e.Rule == scope.Exclude {
			parts = append(parts, "excluded "+short(e.Value))
		} else {
			parts = append(parts, "allowed "+short(e.Value))
		}
	}
	for _, e := range was {
		if !in(now, e) {
			parts = append(parts, "removed "+short(e.Value))
		}
	}
	if len(parts) == 0 {
		return "Changed the terms of the scope"
	}
	if more := len(parts) - 4; more > 0 {
		parts = append(parts[:4], "and "+strconv.Itoa(more)+" more")
	}
	if revision == 1 {
		return "Workspace created, " + strings.Join(parts, ", ")
	}
	return sentenceOf(strings.Join(parts, ", "))
}

// number is the number in an ID, such as 14 in E-014.
func number(id string) int64 {
	_, digits, _ := strings.Cut(id, "-")
	n, _ := strconv.ParseInt(digits, 10, 64)
	return n
}

// traffic is where the traffic proxy went.
func (b *teller) traffic(e casefile.Entry) (Event, bool) {
	few := func(name string) string {
		list, _ := e.Details[name].([]any)
		var out []string
		for _, x := range list[:min(len(list), 3)] {
			out = append(out, fmt.Sprint(x))
		}
		text := strings.Join(out, ", ")
		if more := len(list) - len(out); more > 0 {
			text += " and " + strconv.Itoa(more) + " more"
		}
		return text
	}
	var parts []string
	if s := few("opened"); s != "" {
		parts = append(parts, "The traffic proxy reached "+s)
	}
	if s := few("blocked"); s != "" {
		parts = append(parts, "The traffic proxy was not let through to "+s)
	}
	return Event{Kind: "traffic", Text: strings.Join(parts, ". ")}, len(parts) > 0
}
