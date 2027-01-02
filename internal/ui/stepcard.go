package ui

import (
	"context"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// stepCard shows the action the agent asked for. Enter runs it only once all of
// it was shown, and no key counts in the first moment.
type stepCard struct {
	id           int64
	since        time.Time
	scroll, page int
	more         bool
}

func (c *stepCard) show(m *Model, id int64) { *c = stepCard{id: id, since: m.opts.Now()} }

func (c *stepCard) key(m *Model, s app.AgentStep, k tea.KeyPressMsg) (tea.Cmd, bool) {
	key := k.String()
	switch key {
	case "up", "down", "j", "k", "pgup", "pgdown":
		c.scroll = max(0, scrollBy(k, c.scroll)) // drawing keeps it inside
		return nil, true
	case "enter", "e", "d", "A":
	default:
		return nil, false
	}
	if tooEarly(m, c.since) || c.id != s.ID || !s.Waits {
		return nil, true
	}
	w := m.work
	switch key {
	case "enter":
		if c.more {
			c.scroll += max(1, c.page-1)
			return nil, true
		}
		return m.approveStep(s), true
	case "e":
		if s.Check.Call != nil {
			return m.say("A call to a server cannot be edited. Press d to say no, then tell the agent what you want instead."), true
		}
		return m.beforeRun(func(m *Model) tea.Cmd {
			r := &runMenu{title: "Your version of this step", actions: []app.Action{{Kind: app.OwnCommand, Title: "Write my own command"}}, own: newField(m.look, s.Check.Command, ""), since: m.opts.Now(), instead: s.ID}
			m.push(r)
			return r.look(m)
		}), true
	case "d":
		return m.change(func(ctx context.Context) error { return w.ws.DenyStep(ctx, s.ID) }, func(m *Model) tea.Cmd {
			return m.say("Denied. The agent may not try the same thing again.")
		}), true
	}
	if !s.Always {
		return m.say("This one needs your answer every time."), true
	}
	return m.ask(question{title: "Allow exactly this for 24 hours without asking?", help: "The same action on the same target, no stronger than now. A smaller scope or an exclusion still stops it.", yes: "Always allow it", no: "No",
		then: func(m *Model) tea.Cmd {
			return m.runs(func(ctx context.Context) error { return w.ws.AlwaysAllow(ctx, s.ID) })
		}}), true
}

// runs does something that may start a tool.
func (m *Model) runs(f func(context.Context) error) tea.Cmd {
	return m.beforeRun(func(m *Model) tea.Cmd {
		begin := func(m *Model) tea.Cmd { return m.change(f, nil) }
		if m.work.ws.Ready() {
			return begin(m)
		}
		return m.prepare("Nothing was run. ", begin)
	})
}

func (m *Model) approveStep(s app.AgentStep) tea.Cmd {
	w := m.work
	return m.askThrough(s.Check, false, func(m *Model, typed string, agreed bool) tea.Cmd {
		run := func(ctx context.Context) error { return w.ws.ApproveStep(ctx, s.ID, typed, agreed) }
		if s.Check.Call == nil {
			return m.runs(run)
		}
		return m.readyFor(s.Check, "Nothing was sent. ", func(m *Model) tea.Cmd { return m.change(run, nil) })
	})
}

func (c *stepCard) keys(s app.AgentStep) []hint {
	enter := hint{"enter", "run"}
	if c.more {
		enter.does = "read on"
	}
	out := []hint{enter, {"e", "edit"}, {"d", "deny"}}
	if s.Check.Call != nil {
		out = []hint{enter, {"d", "deny"}}
	}
	if s.Always {
		out = append(out, hint{"A", "always allow"})
	}
	return out
}

// draw fills at most room lines, the keys included.
func (c *stepCard) draw(m *Model, s app.AgentStep, w, room int) []string {
	l, k := m.look, s.Check
	var out []string
	add := func(rows ...string) { out = append(out, rows...) }
	if k.Call != nil {
		add(callRows(l, *k.Call, w, 12)...)
	} else {
		add(wrapCommand(k.Command, w, l.bold)...)
	}
	command := len(out)
	if k.Answer == app.TypeHost {
		add(wrap("! "+sentence(k.Reason), w, l.attention)...)
	}
	for _, r := range k.Reasons {
		add(wrap("! "+sentence(r), w, l.attention)...)
	}
	for i, x := range k.Reaches {
		label, st := "", l.good
		if !x.InScope {
			st = l.attention
		}
		if i == 0 {
			label = "Reaches"
		}
		add(l.factWrap(w, label, x.Name+" "+reachSign(x)+" "+x.Verdict, st)...)
	}
	if len(k.Reaches) == 0 {
		add(l.factWrap(w, "Reaches", "nothing that Rogue can see", l.attention)...)
	}
	where, by := m.place(k)
	where = low(where)
	line := append([]span{{where + spaces(12-cellWidth(where)), l.dim}}, by...)
	if last := len(line) - 1; width(line) > w && last > 1 { // the firewall is never cut
		add(paint(w, nil, line[:last]...), paint(w, nil, span{spaces(12), l.dim}, line[last]))
	} else {
		add(paint(w, nil, line...))
	}
	limit := "at most " + clock(k.Limit)
	if k.Estimate > 0 {
		limit = "about " + clock(k.Estimate) + ", " + limit
	}
	add(l.factWrap(w, "Time", limit, l.plain)...)
	for _, x := range k.Warnings {
		add(wrap(sentence(x), w, l.dim)...)
	}
	reason := len(out)
	add(l.dim.Render("why, the agent says"))
	add(wrap(s.Why, w, l.plain)...)
	if len(s.Evidence) > 0 {
		add(l.factWrap(w, "Because of", strings.Join(s.Evidence, ", "), l.plain)...)
	}
	head := ends(w, nil, []span{l.waits("RUN THIS?")}, []span{{s.Risk, l.attention}})
	body := max(2, room-2)
	if c.more = false; len(out) <= body {
		c.scroll, c.page = 0, body
	} else {
		c.page = max(1, body-1)
		c.scroll = max(0, min(c.scroll, len(out)-c.page))
		c.more = c.scroll+c.page < len(out)
		where := l.attention.Render("lines " + itoa(c.scroll+1) + "–" + itoa(c.scroll+c.page) + " of " + itoa(len(out)))
		out = append(slices.Clone(out[c.scroll:c.scroll+c.page]), where)
	}
	// Empty lines set the parts apart, where all of them and the note below fit.
	if spare := body - len(out) - 4; !c.more && c.scroll == 0 {
		if spare >= 4 {
			out = slices.Insert(slices.Insert(out, reason, ""), command, "")
		}
		if spare >= 2 {
			out = append(append([]string{""}, out...), "")
		}
	}
	return append(append([]string{head}, out...), l.keys(w, c.keys(s)))
}

// factWrap is a fact whose value continues under itself.
func (l look) factWrap(w int, label, value string, st lipgloss.Style) []string {
	return l.factAs(w, low(label), value, st)
}

// factAs is the same with a label that keeps its spelling.
func (l look) factAs(w int, label, value string, st lipgloss.Style) []string {
	const at = 12
	var out []string
	for i, line := range wrap(value, w-at, st) {
		if i > 0 {
			label = ""
		}
		out = append(out, l.dim.Render(label+spaces(at-cellWidth(label)))+line)
	}
	return out
}

// stepBox is the same card over a screen.
type stepBox struct {
	card stepCard
	step app.AgentStep
}

func (m *Model) openStep() tea.Cmd {
	s := m.work.agent.Step
	if s == nil {
		return nil
	}
	b := &stepBox{step: *s}
	b.card.show(m, s.ID)
	m.push(b)
	return nil
}

func (b *stepBox) typing() bool { return false }
func (b *stepBox) width() int   { return 92 }

// waits reports whether this is still what the agent waits for.
func (b *stepBox) waits(m *Model) bool {
	s := m.work.agent.Step
	return s != nil && s.ID == b.step.ID && s.Waits
}

func (b *stepBox) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "esc" {
		m.pop()
		return nil
	}
	if !b.waits(m) {
		return nil
	}
	answered := k.String() == "e" || k.String() == "d" || k.String() == "A" || k.String() == "enter" && !b.card.more
	if answered && !tooEarly(m, b.card.since) {
		m.pop()
	}
	cmd, _ := b.card.key(m, b.step, k)
	return cmd
}

func (b *stepBox) draw(m *Model, w int) []string {
	l := m.look
	if !b.waits(m) {
		return append(wrap("The agent no longer waits for this.", w, l.bold), "", l.hints(w, nil, []hint{{"esc", "close"}}))
	}
	return append(b.card.draw(m, b.step, w, m.h-6), l.hints(w, nil, []hint{{"esc", "close"}}))
}
