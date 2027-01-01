package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// agentSays keeps up with what the agent does.
func (w *work) agentSays(m *Model, v app.AgentView) {
	if w.alone() && w.agent.Busy && !v.Busy {
		w.rests = true
	}
	if v.Step == nil || v.Step.ID != w.card.id {
		w.card = stepCard{}
		if v.Step != nil {
			w.card.show(m, v.Step.ID)
		}
	}
	w.agent = v
}

// assists reports whether the agent works on goals here. In Plan without an AI
// the operator works by hand, and nothing on the screen waits for an agent.
func (w *work) assists() bool {
	g := w.snap.Work
	return w.snap.Mode == app.Plan && (w.snap.HasAI || g != nil && !g.State.Ended()) || w.alone()
}

// goal is what the agent works on, unless it is over. In Learn it stands still
// and stays out of the way, and so does one without a brief in Auto.
func (w *work) goal() *app.Goal {
	if g := w.snap.Work; g != nil && !g.State.Ended() && w.assists() && (g.Brief != nil || !w.alone()) {
		return g
	}
	return nil
}

func (w *work) stepWaits() bool { return w.agent.Step != nil && w.agent.Step.Waits }

// planWaits reports whether a plan is there to be approved.
func (w *work) planWaits() bool {
	g := w.goal()
	return g != nil && g.State == "draft" && len(g.Plan) > 0 && !w.agent.Busy
}

func (w *work) needsYou() bool { return w.stepWaits() || w.agent.Asks != nil || w.planWaits() }

// withAI goes on once there is a service to talk to.
func (m *Model) withAI(next func(*Model) tea.Cmd) tea.Cmd {
	return task(m, func(context.Context) ([]app.AI, error) { return m.app.AIs() }, func(m *Model, list []app.AI, err error) tea.Cmd {
		switch {
		case err != nil:
			return m.problem(err)
		case len(list) == 0:
			return m.noAI()
		}
		return next(m)
	})
}

func (m *Model) noAI() tea.Cmd {
	return m.ask(question{title: "There is no AI yet. Add one now?", help: "It answers questions and can plan with you. Everything else in Rogue works without one.", yes: "Add one", no: "Not now", then: func(m *Model) tea.Cmd {
		m.popups = nil
		return m.addAI()
	}})
}

// toAgent gives the agent something to do, and helps if it cannot.
func (m *Model) toAgent(target string, f func(context.Context) error, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, f(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		share := func(earlier bool) func(*Model) tea.Cmd {
			return func(m *Model) tea.Cmd {
				return do(m, func(ctx context.Context) error { return w.ws.ShareChat(ctx, target, earlier) }, func(m *Model) tea.Cmd { return m.toAgent(target, f, next) })
			}
		}
		switch {
		case errors.Is(err, app.ErrNoAI):
			return m.noAI()
		case errors.Is(err, app.ErrOtherAI):
			m.push(&menu{title: "Another AI has read this chat until now", help: "What may the new one read?", since: m.opts.Now(), items: []menuItem{
				{"Only what comes next", "It knows nothing of the earlier messages", share(false)},
				{"The whole chat", "Everything that was said here goes to the new service", share(true)}}})
			return nil
		case err != nil:
			return m.problem(err)
		}
		cmds := []tea.Cmd{w.reload(m), task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, m.app.FreshSkills(ctx, w.ws) }, func(*Model, struct{}, error) tea.Cmd {
			return nil // Settings shows why, and the agent works without them
		})}
		if next != nil {
			cmds = append(cmds, next(m))
		}
		return tea.Batch(cmds...)
	})
}

// selection is the chat for what is chosen, and how to name it in a message.
func (m *Model) selection() (target, name string, excluded bool) {
	w := m.work
	switch s := m.screen.(type) {
	case *evidence:
		if list := s.list(m); len(list) > 0 {
			x := list[s.at(list)]
			for _, t := range w.snap.Targets {
				if t.Name == x.About && t.State != app.Excluded {
					target = t.Name
				}
			}
			return target, x.ID, false
		}
	case *findings:
		if x, ok := s.current(s.list(m)); ok {
			return x.Host, x.ID, false
		}
	case *work:
		t, p, _ := w.about()
		if p.Number != 0 {
			return t.Name, app.Where(p), t.State == app.Excluded
		}
		return t.Name, "", t.State == app.Excluded
	}
	return "", "", false
}

// askAgent asks about whatever is chosen.
func (m *Model) askAgent() tea.Cmd {
	w := m.work
	target, name, excluded := m.selection()
	if excluded {
		return m.tell(target+" is excluded, so the AI never hears of it.", true)
	}
	title, help := "Ask about "+target, "The AI sees what the case knows, without passwords and excluded systems."
	switch {
	case w.asksBack():
		target, name, title, help = "", "", "Answer the agent", "It goes on with the plan after that."
	case name != "":
		title = "Ask about " + name
	case target == "":
		title = "Ask about the whole engagement"
	}
	return m.withAI(func(m *Model) tea.Cmd {
		p := &prompt{title: title, help: help, does: "ask", field: newField(m.look, "", "What should I look at first?"), size: 80}
		p.use = func(m *Model, words string) tea.Cmd {
			if words == "" {
				p.err = "Type a question first."
				return nil
			}
			if name != "" {
				words = "About " + name + ": " + words
			}
			return m.toAgent(target, func(ctx context.Context) error { return w.ws.Say(ctx, target, words) }, func(m *Model) tea.Cmd {
				m.pop()
				if m.screen != screen(w) {
					return m.openChat(target)
				}
				w.asked, w.toRight = true, m.w < threePanes
				return w.readChat(m, target)
			})
		}
		m.push(p)
		return nil
	})
}

// asksBack reports whether the goal waits for an answer in words.
func (w *work) asksBack() bool {
	g := w.goal()
	return g != nil && !w.agent.Busy && app.Asked(*g)
}

// giveGoal lets the agent write a plan.
func (m *Model) giveGoal() tea.Cmd {
	w := m.work
	if w.alone() {
		return m.openBrief()
	}
	if w.snap.Mode != app.Plan {
		return m.ask(question{title: "Switch to Plan mode?", help: "The agent plans one step at a time there. You approve each one that reaches a target.", yes: "Switch", no: "Stay in " + w.snap.Mode, then: func(m *Model) tea.Cmd {
			return m.setMode(app.Plan, (*Model).giveGoal)
		}})
	}
	return m.withAI(func(m *Model) tea.Cmd {
		p := &prompt{title: "What should the agent do?", help: "It reads the case and writes a plan. Nothing is sent to a target before you approve it.", does: "plan it", field: newField(m.look, "", "Find out which web services 10.0.0.5 runs"), size: 80}
		if w.goal() != nil {
			p.help = "This ends the goal there is now. What was found stays."
		}
		p.use = func(m *Model, goal string) tea.Cmd {
			if goal == "" {
				p.err = "Type a goal first."
				return nil
			}
			return m.toAgent("", func(ctx context.Context) error { return w.ws.SetGoal(ctx, "", goal) }, func(m *Model) tea.Cmd {
				m.pop()
				m.screen, w.toRight, w.planAt = w, true, 0
				return w.readChat(m, "")
			})
		}
		m.push(p)
		return nil
	})
}

// chooseMode offers the modes there are.
func (m *Model) chooseMode() tea.Cmd {
	w := m.work
	p := &menu{title: "How do you want to work?", since: m.opts.Now()}
	if w.agent.Busy {
		p.help = "Switching stops what the agent does now."
	}
	for _, x := range [][2]string{{app.Plan, "The AI plans each step. You approve it before it runs"}, {app.Learn, "The AI asks what you would do and why. You run every step"},
		{app.Auto, "The AI works alone towards your goal, inside limits you set first"}} {
		if x[0] == w.snap.Mode {
			p.at = len(p.items)
		}
		missing := error(nil)
		if x[0] == app.Auto {
			if missing = w.ws.MayWorkAlone(); missing != nil {
				x[1] = "Not here: " + missing.Error()
			}
		}
		p.items = append(p.items, menuItem{x[0], x[1], func(m *Model) tea.Cmd {
			g := w.snap.Work
			switch {
			case x[0] == w.snap.Mode:
				return nil
			case missing != nil:
				return m.problem(missing)
			case x[0] == app.Auto && (g == nil || g.Brief == nil || g.State.Ended()):
				return m.openBrief() // the mode changes once the brief is approved
			}
			return m.setMode(x[0], func(m *Model) tea.Cmd {
				said := m.say("This workspace is in " + x[0] + " mode now.")
				if x[0] == app.Auto {
					w.left, w.toRight = navWork, true
				}
				if x[0] != app.Plan || !w.assists() {
					return said
				}
				// A no still leaves an agent that reads and plans.
				return tea.Batch(said, m.withPermission(func(*Model) tea.Cmd { return nil }))
			})
		}})
	}
	m.push(p)
	return nil
}

func (m *Model) setMode(mode string, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	return m.change(func(ctx context.Context) error { return w.ws.SetMode(ctx, mode) }, func(m *Model) tea.Cmd {
		w.snap.Mode, w.toRight, w.asked = mode, false, false
		if w.left == navWork && !w.alone() {
			w.left = w.lines(m.look)[0].id
		}
		if !w.assists() {
			return next(m)
		}
		return tea.Batch(w.readChat(m, ""), next(m))
	})
}

// stopAgent asks before the agent stops, or before its goal ends.
func (m *Model) stopAgent() tea.Cmd {
	w, g := m.work, m.work.goal()
	switch {
	case w.agent.Busy:
		q := question{title: "Stop the agent?", help: "It stops what it does now.", yes: "Stop", no: "Keep working"}
		if g != nil {
			q.help = "Its goal then stands still, and you can go on later. A tool it started stops too."
		}
		q.then = func(m *Model) tea.Cmd { return m.change(w.ws.PauseAgent, nil) }
		return m.ask(q)
	case g == nil:
		return m.say("The agent is not working.")
	}
	q := question{title: "End this goal?", help: "The agent drops its plan. What was found stays.", yes: "End it", no: "Keep it"}
	if g.State == "draft" {
		q.title, q.help = "Cancel this plan?", "Nothing was sent, and nothing will be."
		q.yes = "Cancel the plan"
	}
	q.then = func(m *Model) tea.Cmd { return m.change(w.ws.EndGoal, nil) }
	return m.ask(q)
}

// goOn lets a goal that stands still continue.
func (m *Model) goOn() tea.Cmd {
	w, g := m.work, m.work.goal()
	if g == nil || w.agent.Busy {
		return nil
	}
	if app.Asked(*g) {
		return m.askAgent()
	}
	if g.Brief != nil && app.AtLimit(*g) || w.alone() && w.oldBrief(g) {
		return m.editBrief()
	}
	begin := func(more bool) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd {
			return m.agentRuns(func(ctx context.Context) error { return w.ws.Continue(ctx, more) }, nil)
		}
	}
	if app.AtLimit(*g) {
		return m.ask(question{title: "Let it use as much again?", help: sentence(g.Reason) + ". The limit for the whole month stays.", yes: "Give it more", no: "No", then: begin(true)})
	}
	return begin(false)(m)
}

// agentRuns starts work that may use tools later.
func (m *Model) agentRuns(f func(context.Context) error, next func(*Model) tea.Cmd) tea.Cmd {
	return m.beforeRun(func(m *Model) tea.Cmd {
		begin := func(m *Model) tea.Cmd { return m.toAgent("", f, next) }
		if m.work.ws.Ready() {
			return begin(m)
		}
		return m.prepare("The agent did not start. ", begin)
	})
}

func (m *Model) approvePlan() tea.Cmd {
	w := m.work
	if !w.planWaits() || tooEarly(m, w.planSince) {
		return nil
	}
	seen := *w.goal()
	begin := func(m *Model) tea.Cmd {
		return m.agentRuns(func(ctx context.Context) error { return w.ws.ApprovePlan(ctx, seen) }, nil)
	}
	switch {
	case !w.alone():
		return begin(m)
	case w.oldBrief(&seen):
		return m.editBrief()
	}
	return m.approveAlone(begin)
}

// inOrder rebuilds a plan from its old numbers, so that no step waits for one
// that is gone or comes later.
func inOrder(plan []app.PlanStep, order []int) []app.PlanStep {
	var out []app.PlanStep
	for i, old := range order {
		s := plan[old]
		after := s.After
		s.After = nil
		for _, n := range after {
			if at := slices.Index(order[:i], n-1); at >= 0 {
				s.After = append(s.After, at+1)
			}
		}
		out = append(out, s)
	}
	return out
}

func (m *Model) planKey(key string) tea.Cmd {
	w, plan := m.work, m.work.goal().Plan
	at := max(0, min(w.planAt, len(plan)-1))
	save := func(list []app.PlanStep) tea.Cmd {
		return m.change(func(ctx context.Context) error { return w.ws.ChangePlan(ctx, list) }, nil)
	}
	order := make([]int, len(plan))
	for i := range order {
		order[i] = i
	}
	to := at
	switch key {
	case "enter":
		p := &prompt{title: "What should this step do?", help: "The agent follows your words. Approving the plan runs nothing by itself.", does: "save", field: newField(m.look, plan[at].What, ""), size: 80}
		p.use = func(m *Model, s string) tea.Cmd {
			if s == "" {
				p.err = "A step needs some words."
				return nil
			}
			m.pop()
			list := slices.Clone(plan)
			list[at].What = s
			return save(list)
		}
		m.push(p)
		return nil
	case "d":
		if len(plan) == 1 {
			return m.say("This is the only step. Press x to cancel the plan.")
		}
		return save(inOrder(plan, slices.Delete(order, at, at+1)))
	case "]":
		to = at + 1
	case "[":
		to = at - 1
	}
	if to == at || to < 0 || to >= len(plan) {
		return nil
	}
	order[at], order[to] = order[to], order[at]
	w.planAt = to
	return save(inOrder(plan, order))
}

// openShare shows the exact text the agent wants to read.
func (m *Model) openShare() tea.Cmd {
	w, s := m.work, m.work.agent.Asks
	if s == nil {
		return nil
	}
	answer := func(yes, always bool) (tea.Cmd, bool) {
		m.pop()
		return do(m, func(context.Context) error { return w.ws.Share(s, yes, always) }, nil), true
	}
	return m.read(reader{title: "May the AI read " + s.What + "?", help: "This is the exact text that would be sent. Look for anything that should stay here.", text: s.Text,
		keys: []hint{{"y", "share this"}, {"a", "share all of it in this chat"}, {"n", "no"}},
		on: func(_ *Model, key string) (tea.Cmd, bool) {
			switch key {
			case "y":
				return answer(true, false)
			case "a":
				return answer(true, true)
			case "n":
				return answer(false, false)
			}
			return nil, false
		}})
}

// thinking is shown while the AI works.
var thinking = []string{"Sifting the dunes…", "Reading the tracks…", "Following the wind…", "Counting the grains…"}

func (w *work) waitingLine(m *Model) string {
	if d := w.agent.Doing; d != "" {
		return sentence(strings.ReplaceAll(d, "_", " ")) + "…"
	}
	return thinking[int(m.opts.Now().Sub(w.agent.Since)/(8*time.Second))%len(thinking)]
}
