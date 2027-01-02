package ui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// hasRight reports whether the agent has a pane now.
func (w *work) hasRight() bool { return w.assists() || w.learns() || w.asked }

// layout has room for the pane if it is there, or if it is asked for.
func (w *work) layout(m *Model, width, height int) Layout {
	return m.wide.layOut(width, height, w.hasRight() && (width >= threePanes || w.toRight))
}

// proposed is a suggestion of the agent, or nil if this is something else.
func (w *work) proposed(id int64) *app.Job {
	for i, j := range w.snap.Jobs {
		if id != 0 && j.ID == id && j.State == "proposed" {
			return &w.snap.Jobs[i]
		}
	}
	return nil
}

// suggested lists what the agent proposed since the last question.
func (w *work) suggested() (out []app.Job) {
	for i := len(w.chat.Turns) - 1; i >= 0 && w.chat.Turns[i].By != "you"; i-- {
		for _, d := range w.chat.Turns[i].Did {
			if j := w.proposed(d.Action); j != nil {
				out = append(out, *j)
			}
		}
	}
	return out
}

// rightKey has the keys of the agent's pane.
func (w *work) rightKey(m *Model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	key := k.String()
	switch key {
	case "esc":
		w.toRight = w.learns() && w.snap.Lesson != nil // back to the coach
		if !w.assists() {
			w.asked = false
		}
		return nil, true
	case "x":
		return m.stopAgent(), true
	}
	switch {
	case w.agent.Asks != nil:
		if key == "enter" {
			return m.openShare(), true
		}
	case w.stepWaits():
		return w.card.key(m, *w.agent.Step, k)
	case len(w.skipped()) > 0:
		list := w.skipped()
		if at, ok := move(k, min(w.planAt, len(list)-1), len(list)); ok {
			w.planAt = at
			return nil, true
		}
		if key == "enter" {
			return m.tryJob(list[min(w.planAt, len(list)-1)]), true
		}
	case w.goal() != nil && !w.agent.Busy:
		if key == "enter" {
			return m.goOn(), true
		}
	default:
		list := w.suggested()
		if at, ok := move(k, w.planAt, len(list)); ok {
			w.planAt = max(0, at)
			return nil, true
		}
		if key == "enter" && len(list) > 0 {
			return m.tryJob(list[min(w.planAt, len(list)-1)]), true
		}
	}
	_, moves := move(k, 0, 1)
	return nil, moves || key == "enter"
}

// agentKeys adds the way back to the lesson.
func (w *work) agentKeys() []hint {
	if w.learns() {
		keys := append(w.rightKeys(), hint{"esc", "back to the coach"})
		if w.result() != "" {
			keys = append([]hint{{"t", "talk about the result"}}, keys...)
		}
		return keys
	}
	return w.rightKeys()
}

func (w *work) rightKeys() []hint {
	g := w.goal()
	switch {
	case w.agent.Asks != nil:
		return []hint{{"enter", "see the exact text"}, {"x", "stop agent"}}
	case w.stepWaits():
		return append(w.card.keys(*w.agent.Step), hint{"x", "stop agent"})
	case len(w.skipped()) > 0:
		return []hint{{"enter", "try it yourself"}, {"↑↓", "choose"}}
	case w.alone() && (w.agent.Busy || g != nil):
		return []hint{{"a", "ask"}, {"c", "chat"}}
	case w.agent.Busy:
		return []hint{{"a", "ask"}, {"x", "stop agent"}, {"c", "chat"}}
	case g != nil:
		does := "go on"
		if app.Asked(*g) {
			does = "answer"
		} else if app.AtLimit(*g) {
			does = "give it more"
		}
		return []hint{{"enter", does}, {"g", "change goal"}, {"x", "end goal"}, {"c", "chat"}}
	case len(w.suggested()) > 0:
		return []hint{{"enter", "look at it"}, {"a", "ask"}, {"c", "chat"}}
	}
	if w.alone() {
		return []hint{{"a", "ask"}, {"c", "chat"}}
	}
	return []hint{{"a", "ask"}, {"g", "give a goal"}, {"c", "chat"}}
}

func (w *work) drawRight(m *Model, width, height int) []string {
	if w.coaches() {
		return w.drawCoach(m, width, height)
	}
	l := m.look
	in := width - 2
	top, fixed := w.agentTop(m, in)
	var card []string
	room := height - 1 - min(len(top), max(4, height/4))
	switch {
	case w.agent.Asks != nil:
		s := w.agent.Asks
		card = append([]string{l.cardTop(in)}, wrap("May the AI read "+s.What+"?", in, l.bold)...)
		for i, line := range strings.Split(s.Text, "\n") {
			if i == 4 {
				card = append(card, l.dim.Render("…"))
				break
			}
			card = append(card, paint(in, nil, span{line, l.dim}))
		}
		card = append(card, l.keys(in, []hint{{"enter", "see the exact text"}}))
	case w.stepWaits():
		card = append([]string{l.cardTop(in)}, w.card.draw(m, *w.agent.Step, in, room-1)...)
	}
	if len(card) > 0 {
		if note := wrap("You can keep working. The agent waits here until you answer.", in, l.dim); len(card)+len(note)+min(len(top), 6) < height {
			card = append(card, note...)
		}
		if !w.toRight {
			card[len(card)-1] = l.keys(in, []hint{{"tab", "to answer"}})
		}
	}
	space := max(0, height-1-len(card))
	if len(top) > space { // the lines between the steps go first
		top = slices.DeleteFunc(top, func(r string) bool { return r == l.between() })
	}
	if len(top) > space { // the newest matters more than what is between it and the goal
		if fixed < space {
			top = append(top[:fixed:fixed], top[len(top)-space+fixed:]...)
		} else {
			top = top[:space]
		}
	}
	out := inset(append([]string{""}, block(top, in, space)...), 1)
	return append(out, l.onCard(inset(block(card, in, len(card)), 1))...)
}

func stepMark(l look, s string) span {
	switch s {
	case "done":
		return span{over + " ", l.accent}
	case "running":
		return span{l.sign(waiting) + " ", l.attention}
	case "skipped":
		return span{"– ", l.dim}
	case "failed", "interrupted":
		return span{"! ", l.attention}
	}
	return span{"○ ", l.dim}
}

// agentTop is everything above a card. Fixed is how many lines of it stay when
// there is no room for all.
func (w *work) agentTop(m *Model, in int) (out []string, fixed int) {
	l, v, g := m.look, w.agent, w.goal()
	title, state := "Agent", ""
	if v.Busy {
		state = clock(m.opts.Now().Sub(v.Since))
	}
	if g == nil && !w.asked && w.snap.Work != nil && !v.Busy && w.assists() {
		g = w.snap.Work // how the last one ended
	}
	brief := g != nil && g.Brief != nil && w.alone()
	if brief {
		title = "Brief"
	} else if g != nil {
		title = "Plan"
	}
	bold := l.plain
	if w.toRight {
		bold = l.key
	}
	out = []string{ends(in, nil, []span{{caps(title), bold}}, []span{{state, l.dim}})}
	add := func(rows ...string) { out = append(out, rows...) }
	if g == nil && w.alone() && !w.asked && !v.Busy {
		add(l.help("There is no brief yet. Press b to say what the agent may do alone.", in)...)
		return append(append(out, w.flagLine(l, in)...), w.problem(l, in, "")...), 1
	}
	if g == nil {
		out = append(out, w.lastAnswer(m, in)...)
		if !v.Busy {
			out = append(out, w.flagLine(l, in)...)
		}
		return out, 1
	}
	add(wrap(g.Goal, in, l.bold)...)
	add("")
	if brief {
		add(w.used(m, in, *g, m.w < threePanes)...) // beside the overview, that has the bars
		add("")
	}
	fixed = len(out)
	add(w.steps(l, in, g.Plan)...)
	switch {
	case v.Busy:
		add("")
		add(w.live(m, in)...)
	case brief && w.oldBrief(g) && !g.State.Ended():
		add("")
		add(wrap("Stands still: the scope changed since the brief was approved. Press b to look at it again.", in, l.attention)...)
	case g.State == "done":
		add("", l.good.Render("✓ Done"))
		add(wrap(g.Reason, in, l.plain)...)
		if brief {
			add(append([]string{""}, l.help("Press b for a new brief.", in)...)...)
		} else {
			add(append([]string{""}, l.help("Press g for a new goal.", in)...)...)
		}
	case g.State == "stopped":
		add(append([]string{""}, l.help("You ended this goal. Press g for a new one.", in)...)...)
	default:
		add("")
		add(w.lastWords(m, in)...)
		if g.Reason != "" {
			add(wrap("Stands still: "+g.Reason, in, l.attention)...)
		} else if g.State == "draft" {
			add(wrap("An earlier version of Rogue planned this, and nobody approved it. Press "+w.onKey()+" to go on, one step at a time.", in, l.attention)...)
		}
		add(w.problem(l, in, g.Reason)...)
	}
	if brief && w.snap.Away != nil {
		add(w.skippedRows(l, in)...)
	}
	return out, fixed
}

func (w *work) onKey() string {
	if w.alone() {
		return "p"
	}
	return "enter"
}

// steps lists what is over and what comes next. What an older version planned
// further ahead is not shown as if it were promised.
func (w *work) steps(l look, in int, plan []app.PlanStep) (out []string) {
	last, final := -1, -1
	for i, s := range plan {
		if s.State != "waiting" {
			final = i
		}
		if s.State.Ended() && s.Result+s.Reason != "" {
			last = i
		}
	}
	for i, s := range plan {
		if s.State == "waiting" {
			continue
		}
		mark, over := stepMark(l, string(s.State)), s.State.Ended()
		var right []span
		switch {
		case s.State == "running" && w.stepWaits():
			mark, right = span{l.sign(waiting) + " ", l.attention}, []span{{"waits", l.attention}}
		case len(s.Evidence) > 0:
			right = []span{{app.EvidenceID(s.Evidence[len(s.Evidence)-1]), l.ref}}
		case s.State != "running" && s.State != "done":
			right = []span{{strings.ReplaceAll(string(s.State), "_", " "), l.dim}}
		}
		out = append(out, ends(in, nil, []span{mark, {s.What, l.plain}}, right))
		says := s.Result
		if !over && (w.stepWaits() || w.alone()) {
			says = "" // the card says why, and nobody reads it in Auto
		} else if !over {
			says = s.Why
		} else if s.State != "done" && s.Reason != "" {
			says = s.Reason
		}
		line := l.between()
		if i == final {
			line = " "
		}
		if says == "" {
			if i < final {
				out = append(out, line)
			}
			continue
		}
		lines := []string{l.dim.Render(cut(says, in-2, "…"))}
		if !over || i == last { // the next step follows from this one, so all of it shows
			lines = wrap(says, in-2, l.dim)
		}
		for _, x := range lines {
			out = append(out, line+" "+x)
		}
	}
	return out
}

func (w *work) problem(l look, in int, known string) []string {
	if p := w.agent.Problem; p != "" && p != known && !w.agent.Busy {
		return wrap("The agent stopped: "+p, in, l.attention)
	}
	return nil
}

// live is what the agent does at this moment.
func (w *work) live(m *Model, in int) []string {
	l, v := m.look, w.agent
	if v.Step != nil && v.Step.Waits || v.Asks != nil {
		return nil
	}
	if !v.Until.IsZero() {
		return wrap("Waits for the testing hours, until "+moment(v.Until, m.opts.Now())+". This doesn’t count as work.", in, l.attention)
	}
	out := []string{paint(in, nil, span{m.spinner() + " ", l.info}, span{w.waitingLine(m), l.plain})}
	if v.Note != "" {
		out = append(out, wrap(v.Note, in, l.attention)...)
	}
	if v.Text != "" && !w.alone() {
		out = append(out, wrap(v.Text, in, l.plain)...)
	}
	return out
}

// lastWords is the newest thing the agent wrote.
func (w *work) lastWords(m *Model, in int) []string {
	for _, t := range slices.Backward(w.chat.Turns) {
		if t.By == "you" {
			break
		}
		if t.By == "agent" && strings.TrimSpace(t.Text) != "" {
			return append(append(wrap(strings.TrimSpace(t.Text), in, m.look.plain), missingLine(m.look, in, t)...), "")
		}
	}
	return nil
}

// lastAnswer is the newest question with what came of it.
func (w *work) lastAnswer(m *Model, in int) []string {
	l := m.look
	var out []string
	add := func(rows ...string) { out = append(out, rows...) }
	from := -1
	for i, t := range slices.Backward(w.chat.Turns) {
		if t.By == "you" {
			from = i
			break
		}
	}
	if from < 0 && !w.agent.Busy {
		add(l.dim.Render("It waits for you."), "")
		if len(w.flagLine(l, in)) > 0 { // which says what g does
			return append(out, l.help("Press a to ask about what is selected.", in)...)
		}
		return append(out, l.help("Press a to ask about what is selected, or g to give it a goal.", in)...)
	}
	if from >= 0 {
		for i, t := range w.chat.Turns[from:] {
			if i == 0 {
				add(wrap(t.Text, in, l.dim)...)
				add("")
				continue
			}
			add(w.didLines(l, in, t)...)
			if s := strings.TrimSpace(t.Text); s != "" {
				add(wrap(s, in, l.plain)...)
				add(missingLine(l, in, t)...)
			}
		}
	}
	if w.agent.Busy {
		return append(out, w.live(m, in)...)
	}
	if e := w.result(); e != "" {
		add("", l.fact(in, "New result", span{e, l.plain}))
		add(l.keys(in, []hint{{"t", "talk about it"}}))
	}
	list := w.suggested()
	if len(list) > 0 {
		add("", l.label("It suggests"), l.dim.Render("Nothing runs until you start it."))
	}
	for i, j := range list {
		add(l.row(in, w.toRight && i == min(w.planAt, len(list)-1), []span{{jobName(j), l.plain}}, nil))
	}
	return append(out, w.problem(l, in, "")...)
}

// didLines says what the agent did in a turn. What it only suggested is not
// something it did.
func (w *work) didLines(l look, in int, t app.Turn) (out []string) {
	for _, d := range t.Did {
		if w.proposed(d.Action) != nil {
			out = append(out, paint(in, nil, span{"→ ", l.attention}, span{"Suggests: " + d.What, l.dim}))
			continue
		}
		mark := span{"✓ ", l.good}
		if d.Failed {
			mark = span{"– ", l.dim}
		} else if d.Open {
			mark = span{"○ ", l.dim}
		}
		var right []span
		if len(d.Evidence) > 0 {
			right = []span{{d.Evidence[0], l.ref}}
		}
		out = append(out, ends(in, nil, []span{mark, {sentence(d.What), l.dim}}, right))
	}
	return out
}

func missingLine(l look, in int, t app.Turn) []string {
	if len(t.Missing) == 0 {
		return nil
	}
	return wrap("! There is no "+strings.Join(t.Missing, " or ")+" in this case.", in, l.attention)
}
