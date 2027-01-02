package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// giveGoal lets the agent work on something, one step at a time. In a lab Rogue has a goal to suggest, and
// the operator says first whether they want that one.
func (m *Model) giveGoal() tea.Cmd {
	flag := m.flagGoal()
	if m.work.alone() {
		return m.briefFor(flag, false)
	}
	if flag == "" {
		return m.goalOf("")
	}
	m.push(&menu{title: "What should the agent do?", help: "You read the whole goal before it is set.", since: m.opts.Now(), items: []menuItem{
		{"Get the flag", "It looks for a way in and shows you the flag", func(m *Model) tea.Cmd { return m.goalOf(flag) }},
		{"Write my own goal", "", func(m *Model) tea.Cmd { return m.goalOf("") }}}})
	return nil
}

// getFlag is the first answer of giveGoal, for whoever chose it in search.
func (m *Model) getFlag() tea.Cmd {
	if m.work.alone() {
		return m.briefFor(m.flagGoal(), true)
	}
	return m.goalOf(m.flagGoal())
}

// flagGoal is the goal that Rogue suggests here, or nothing.
func (m *Model) flagGoal() string {
	target, _, excluded := m.selection()
	if excluded {
		target = ""
	}
	return m.work.snap.FlagGoal(target)
}

// goalOf asks for the goal, with this text to begin with. Only the operator sets
// it, with Enter in the field.
func (m *Model) goalOf(text string) tea.Cmd {
	w := m.work
	if w.snap.Mode != app.Plan {
		return m.ask(question{title: "Switch to Plan mode?", help: "The agent plans one step at a time there. You approve each one that reaches a target.", yes: "Switch", no: "Stay in " + w.snap.Mode, then: func(m *Model) tea.Cmd {
			return m.setMode(app.Plan, func(m *Model) tea.Cmd { return m.goalOf(text) })
		}})
	}
	return m.withAI(func(m *Model) tea.Cmd {
		p := &prompt{title: "What should the agent do?", help: "It plans one step at a time. Nothing is sent to a target before you say yes to that step.", does: "start", field: newField(m.look, text, "Find out which web services 10.0.0.5 runs"), size: 80}
		if w.goal() != nil {
			p.help = "This ends the goal there is now. What was found stays."
		}
		p.use = func(m *Model, goal string) tea.Cmd {
			if goal == "" {
				p.err = "Type a goal first."
				return nil
			}
			return m.agentRuns(func(ctx context.Context) error { return w.ws.SetGoal(ctx, "", goal) }, func(m *Model) tea.Cmd {
				m.pop()
				m.screen, w.toRight, w.planAt = w, true, 0
				return w.readChat(m, "")
			})
		}
		if text == "" {
			m.push(p)
		} else {
			m.push(&goalPrompt{prompt: p})
		}
		return nil
	})
}

// goalPrompt also shows the whole text below its field, which has only one line.
// Nobody should agree to words that they did not see.
type goalPrompt struct {
	*prompt
	rows int // as many as there were, so that the box does not jump
}

func (p *goalPrompt) draw(m *Model, w int) []string {
	rows := p.prompt.draw(m, w)
	whole := wrap(p.field.value(), w, m.look.plain)
	if room := max(1, m.h-15); len(whole) > room { // much more than Rogue wrote: what is typed now stays in sight
		whole = append([]string{m.look.dim.Render("…")}, whole[len(whole)-room+1:]...)
		p.rows = 0
	}
	p.rows = max(p.rows, len(whole))
	whole = append([]string{m.look.dim.Render("All of it, as the agent gets it:")}, block(whole, w, p.rows)...)
	const field = 4 // the title and the box
	return append(append(append([]string{}, rows[:field]...), append(whole, "")...), rows[field:]...)
}

// flagLine mentions quietly, in a lab, that there is a goal to suggest.
func (w *work) flagLine(l look, in int) []string {
	if !w.snap.Scope.Lab || !w.assists() {
		return nil
	}
	return []string{"", paint(in, nil, span{"g", l.key}, span{"  get the flag, or give another goal", l.dim})}
}
