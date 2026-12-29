package ui

import (
	"context"
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// alone reports whether the workspace is in Autonomous mode.
func (w *work) alone() bool { return w.snap.Mode == app.Autonomous }

// oldBrief reports whether a goal's brief was approved for another scope.
func (w *work) oldBrief(g *app.Goal) bool {
	return g != nil && g.Brief != nil && g.Brief.Revision != w.snap.Scope.Version
}

// openBrief asks what the agent may do alone, or goes on where that was left.
func (m *Model) openBrief() tea.Cmd { return m.briefFor("", false) }

// briefFor is openBrief with a goal to begin with. One that the operator wrote
// before stays, unless this one was chosen. Nothing is saved before they go on.
func (m *Model) briefFor(goal string, chosen bool) tea.Cmd {
	w := m.work
	if err := w.ws.MayWorkAlone(); err != nil {
		return m.problem(err)
	}
	return m.withAI(func(m *Model) tea.Cmd {
		return task(m, w.ws.BriefDraft, func(m *Model, d app.BriefDraft, err error) tea.Cmd {
			if err != nil {
				return m.problem(err)
			}
			if goal == "" || d.Goal != "" && !chosen {
				return m.briefForm(&d, nil, "")
			}
			d.Goal, d.Step = goal, ""
			return m.briefForm(&d, nil, goal)
		})
	})
}

// editBrief changes the brief of the goal there is.
func (m *Model) editBrief() tea.Cmd {
	g := m.work.goal()
	if g == nil || g.Brief == nil {
		return m.openBrief()
	}
	d := app.BriefOf(*g)
	return m.briefForm(&d, g, "")
}

// briefForm shows the questions. Old is the goal whose brief they change, and
// suggested is one that Rogue filled in.
func (m *Model) briefForm(d *app.BriefDraft, old *app.Goal, suggested string) tea.Cmd {
	w := m.work
	return task(m, w.ws.BriefFacts, func(m *Model, facts app.BriefFacts, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if facts.NoIssues != "" {
			d.Allow(app.AllowIssues, false)
		}
		f := &form{steps: []string{"Goal", "Time", "AI spending", "Allowed", "Review"}, at: d.Step, typed: map[string]string{}, inWork: true, saved: d.Step != "" && old == nil,
			changes: old != nil, unsaved: old != nil, leave: func(m *Model) tea.Cmd { m.screen = w; return nil }}
		if old != nil {
			d.Step, f.steps = "review", f.steps[1:]
		} else if d.Step == "" {
			d.Step = "goal"
		}
		f.save = func(step string) func(context.Context) error {
			c := *d
			c.Step = step
			return func(ctx context.Context) error {
				if old != nil {
					return nil // nothing changes before the operator says so at the end
				}
				return w.ws.KeepBriefDraft(ctx, c)
			}
		}
		f.pages = func() []page {
			pages := briefPages(m, d, facts, old)
			for i := range pages {
				if pages[i].id == "goal" && suggested != "" && d.Goal == suggested {
					pages[i].help = "Rogue suggests this. Change it as you like. " + suggested
				}
			}
			return pages
		}
		f.finish = func(m *Model) tea.Cmd {
			c, seen := *d, w.snap.Scope.Version
			if old != nil {
				return m.saveBrief(f, c, seen, old)
			}
			return m.agentRuns(func(ctx context.Context) error { return w.ws.StartBrief(ctx, c, seen) }, (*Model).watchAgent)
		}
		f.show(m, d.Step)
		m.screen = f
		return nil
	})
}

// watchAgent shows the agent's work.
func (m *Model) watchAgent() tea.Cmd {
	w := m.work
	m.screen, w.toRight, w.asked, w.planAt, w.chats = w, true, false, 0, true
	return tea.Batch(w.reload(m), w.readChat(m, ""))
}

func (m *Model) saveBrief(f *form, d app.BriefDraft, seen int64, old *app.Goal) tea.Cmd {
	w := m.work
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, w.ws.ChangeBrief(ctx, d, seen) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if err != nil {
			f.err = sentence(err.Error())
			return w.reload(m)
		}
		if old.State == "draft" {
			return tea.Batch(m.watchAgent(), m.say("The brief is changed. The plan still waits for you."))
		}
		return tea.Batch(m.watchAgent(), m.agentRuns(func(ctx context.Context) error { return w.ws.Continue(ctx, false) }, nil))
	})
}

func timeText(d time.Duration) string {
	if d%time.Hour != 0 && d > time.Hour {
		return clock(d)
	}
	return long(d)
}

// unless leaves a field empty, so that nobody types behind a number that is
// already there.
func unless(empty bool, s string) string {
	if empty {
		return ""
	}
	return s
}

func briefPages(m *Model, d *app.BriefDraft, facts app.BriefFacts, old *app.Goal) []page {
	const other = "Something else"
	pick := func(values []string, now string) (string, string) {
		for _, v := range values {
			if v == now {
				return now, ""
			}
		}
		return "other", now
	}
	hours := []time.Duration{time.Hour, 4 * time.Hour, 8 * time.Hour}
	var times []option
	var texts []string
	for _, h := range hours {
		times, texts = append(times, option{value: timeText(h), label: timeText(h)}), append(texts, timeText(h))
	}
	timeNow, otherTime := pick(texts, timeText(d.Time))
	times = append(times, option{value: "other", label: other, right: otherTime})

	spend := page{id: "spend", step: "AI spending", title: "How much may it spend on AI?"}
	limit, amounts := "$"+money(d.Dollars), []string{"$2.00", "$5.00", "$10.00"}
	enough := "Enough for most 4-hour jobs"
	if facts.Priced {
		spend.help = "You’ve used $" + money(facts.Month) + " of $" + money(facts.MonthLimit) + " this month."
	} else {
		limit, amounts, enough = app.Commas(d.Tokens)+" tokens", []string{"500,000 tokens", "1,000,000 tokens", "3,000,000 tokens"}, ""
		spend.help = "Rogue doesn’t know the price of this AI, so the limit counts tokens."
	}
	spendNow, otherSpend := pick(amounts, limit)
	for i, a := range amounts {
		o := option{value: a, label: a}
		if i == 1 {
			o.help = enough
		}
		spend.choices = append(spend.choices, o)
	}
	spend.choices = append(spend.choices, option{value: "other", label: other, right: otherSpend})
	spend.chosen = func() string { return spendNow }
	setSpend := func(s string) error {
		if facts.Priced {
			v, err := app.Dollars(s)
			if err == nil && v == 0 {
				err = errors.New("a limit must be more than zero")
			}
			if err == nil {
				d.Dollars = v
			}
			return err
		}
		n, err := app.Count(strings.TrimSuffix(s, " tokens"))
		if err == nil {
			d.Tokens = n
		}
		return err
	}
	spend.pick = func(s string) string {
		if s == "other" {
			return "amount"
		}
		_ = setSpend(s) // it is one of ours
		return ""
	}
	amount := page{id: "amount", step: "AI spending", hidden: true, next: "allowed", title: "How much may it spend?", help: "In dollars. It warns at 90% and stops at the limit.", placeholder: "7.50",
		get: func() string { return unless(spendNow != "other", money(d.Dollars)) }, set: setSpend}
	if !facts.Priced {
		amount.title, amount.help, amount.placeholder = "How many tokens may it use?", "It warns at 90% and stops at the limit.", "2000000"
		amount.get = func() string { return unless(spendNow != "other", app.Commas(d.Tokens)) }
	}

	goal := page{id: "goal", step: "Goal", title: "What should it do?", help: "Say what you want to know, in your own words.", placeholder: "Map all in-scope hosts and find likely weaknesses",
		get: func() string { return d.Goal }, set: func(s string) error {
			if strings.TrimSpace(s) == "" {
				return errors.New("a few words are enough")
			}
			d.Goal = s
			return nil
		}}
	if g := m.work.snap.Work; g != nil && !g.State.Ended() {
		goal.tip = "Starting ends the goal there is now. What was found stays."
	}
	next := ""
	if d.Allows(app.AllowPasswords) && !d.MayLock {
		next = "lock"
	}
	pages := []page{
		{id: "time", step: "Time", title: "How long may it work?", help: "It stops by itself, even if it isn’t finished.", choices: times, chosen: func() string { return timeNow },
			pick: func(s string) string {
				if s == "other" {
					return "hours"
				}
				for _, h := range hours {
					if timeText(h) == s {
						d.Time = h
					}
				}
				return ""
			}},
		{id: "hours", step: "Time", hidden: true, next: "spend", title: "How many hours may it work?", help: "Waiting for the testing hours doesn’t count.", placeholder: "6, or 90m",
			get: func() string {
				return unless(timeNow != "other", strings.TrimSuffix(strings.TrimSuffix(d.Time.String(), "0s"), "0m"))
			}, set: func(s string) error {
				t, err := app.Hours(s)
				if err == nil {
					d.Time = t
				}
				return err
			}},
		spend, amount,
		{id: "allowed", step: "Allowed", next: next, title: "What may it do without asking?", help: "Anything you leave off is skipped and listed for you.",
			tip: "Password guessing can lock accounts, so Rogue then asks whether the client allows that.",
			items: func() (out []option) {
				for _, c := range app.Allowances {
					o := option{label: c.Label, right: c.Help}
					if c.Value == app.AllowIssues && facts.NoIssues != "" {
						o.right = "not possible yet"
					}
					out = append(out, o)
				}
				return out
			},
			marked: func(i int) bool { return d.Allows(app.Allowances[i].Value) },
			toggle: func(i int) {
				if v := app.Allowances[i].Value; v != app.AllowIssues || facts.NoIssues == "" {
					d.Allow(v, !d.Allows(v))
				}
			},
			enough: func() error { return nil }},
		{id: "lock", step: "Allowed", hidden: true, next: "review", title: "This may lock accounts. Does the client allow it?", help: "Guessing passwords can shut people out of their own accounts.",
			choices: []option{{value: "no", label: "No", help: "Password guessing stays off"}, {value: "yes", label: "Yes, the client allows it", help: "The agent may guess passwords if it finds that useful"}},
			chosen:  func() string { return "no" }, pick: func(s string) string {
				if d.MayLock = s == "yes"; !d.MayLock {
					d.Allow(app.AllowPasswords, false)
				}
				return ""
			}},
		briefReview(m, d, limit, old),
	}
	if old != nil {
		return pages
	}
	return append([]page{goal}, pages...)
}

func briefReview(m *Model, d *app.BriefDraft, limit string, old *app.Goal) page {
	p := page{id: "review", step: "Review", title: "Ready to start", help: "Choose any line to change it.", finish: "Start", note: "If the firewall or VPN fails, the agent pauses.",
		tip: "The agent writes a plan first. It starts once you approve that too."}
	if old != nil {
		p.title, p.finish, p.tip = "Change the brief", "Save and go on", "The agent stands still while this is saved. What it used so far counts."
		if m.work.oldBrief(old) {
			p.tip = "The scope changed, so look at every line again."
		}
		if old.State == "draft" {
			p.finish = "Save"
		}
	}
	p.review = func() []option {
		never := "nothing"
		var list []string
		for _, e := range m.work.snap.Scope.Entries {
			if e.Excluded {
				list = append(list, e.Value)
			}
		}
		if len(list) > 0 {
			never = strings.Join(list, ", ")
		}
		if len(list) > 3 {
			never = strings.Join(list[:2], ", ") + " and " + itoa(len(list)-2) + " more"
		}
		lines := []option{
			{value: "goal", label: "Goal", right: d.Goal}, {value: "time", label: "Time", right: timeText(d.Time)}, {value: "spend", label: "AI spending", right: limit},
			{value: "allowed", label: "Allowed", right: itoa(len(d.Allowed)) + " of " + itoa(len(app.Allowances))},
			{label: "Traffic", right: "at most " + itoa(app.TargetRate) + " a second per target", fixed: "Rogue keeps to this in every job."},
			{label: "Never touch", right: never, fixed: "Change this in Scope. Your answers here are kept."},
		}
		if old != nil {
			lines[0].fixed = "For another goal, start a new brief with g."
		}
		return lines
	}
	return p
}

// approveAlone says what working alone needs, before it starts.
func (m *Model) approveAlone(begin func(*Model) tea.Cmd) tea.Cmd {
	h := m.work.ws.Host()
	stop := "rogue runner stop --all"
	if h.Remote {
		stop = h.Stop
	}
	return m.ask(question{title: "Let the agent work alone now?", yes: "Start", no: "Not yet", then: begin,
		help: "It works only while Rogue is open, and this computer is awake and connected. To stop every tool at once, even without this window, run: " + stop})
}

// aloneKey has the keys that work in every pane while the agent works alone.
func (w *work) aloneKey(m *Model, key string) (tea.Cmd, bool) {
	g := w.goal()
	switch key {
	case "b":
		return m.editBrief(), true
	case "p":
		if w.agent.Busy {
			return m.change(w.ws.PauseAgent, nil), true
		}
		if g != nil && g.State != "draft" {
			return m.goOn(), true
		}
	case "x":
		if w.agent.Busy || len(w.jobs(isBusy)) > 0 {
			return m.ask(question{title: "Stop everything?", help: "The agent and every tool in this workspace stop. What arrived so far is kept, and the goal waits for you.", yes: "Stop everything", no: "Keep working",
				then: func(m *Model) tea.Cmd { return m.change(w.ws.StopAll, nil) }}), true
		}
	case "t":
		if g != nil && g.State != "draft" {
			return m.ask(question{title: "Take over?", help: "This switches to Assist. The agent stops what it does now, and asks you before each step from then on.", yes: "Take over", no: "Leave it",
				then: func(m *Model) tea.Cmd {
					return m.setMode(app.Assist, func(m *Model) tea.Cmd {
						w.toRight = true
						return m.say("You approve each step now. Press enter to go on.")
					})
				}}), true
		}
	}
	return nil, false
}

// aloneKeys are the keys above that do something now.
func (w *work) aloneKeys() []hint {
	g := w.goal()
	switch {
	case w.agent.Busy:
		out := []hint{{"p", "pause"}, {"x", "stop everything"}}
		if g != nil && g.State != "draft" {
			out = append(out, hint{"t", "take over"})
		}
		return append(out, hint{"b", "edit brief"})
	case g == nil:
		return []hint{{"b", "write a brief"}}
	case g.State == "draft":
		return []hint{{"b", "edit brief"}}
	}
	return []hint{{"p", "go on"}, {"t", "take over"}, {"b", "edit brief"}}
}
