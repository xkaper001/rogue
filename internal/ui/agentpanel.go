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
	case w.planWaits():
		plan := w.goal().Plan
		if at, ok := move(k, min(w.planAt, len(plan)-1), len(plan)); ok {
			w.planAt = at
			return nil, true
		}
		switch key {
		case "ctrl+s":
			return m.approvePlan(), true
		case "enter", "d", "[", "]":
			return m.planKey(key), true
		}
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
		if key == "enter" && w.goal().State != "draft" {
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
		return append(w.rightKeys(), hint{"esc", "back to the coach"})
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
	case w.planWaits():
		return []hint{{"^S", "approve"}, {"↑↓", "choose"}, {"enter", "edit step"}, {"d", "remove"}, {"] [", "move"}, {"g", "change goal"}, {"x", "cancel plan"}}
	case len(w.skipped()) > 0:
		return []hint{{"enter", "try it yourself"}, {"↑↓", "choose"}}
	case w.alone() && (w.agent.Busy || g != nil):
		return []hint{{"a", "ask"}, {"c", "chat"}}
	case w.agent.Busy:
		return []hint{{"a", "ask"}, {"x", "stop agent"}, {"c", "chat"}}
	case g != nil && g.State == "draft":
		return []hint{{"a", "answer"}, {"g", "change goal"}, {"x", "cancel plan"}}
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
	top := w.agentTop(m, in)
	var card []string
	room := height - 1 - min(len(top), max(4, height/4))
	switch {
	case w.agent.Asks != nil:
		s := w.agent.Asks
		card = append([]string{l.rule(in)}, wrap("May the AI read "+s.What+"?", in, l.bold)...)
		for i, line := range strings.Split(s.Text, "\n") {
			if i == 4 {
				card = append(card, l.dim.Render("…"))
				break
			}
			card = append(card, paint(in, nil, span{line, l.dim}))
		}
		card = append(card, l.hints(in, []hint{{"enter", "see the exact text"}}, nil))
	case w.stepWaits():
		card = append([]string{l.rule(in)}, w.card.draw(m, *w.agent.Step, in, room-1)...)
	}
	if len(card) > 0 {
		if note := wrap("You can keep working. The agent waits here until you answer.", in, l.dim); len(card)+len(note)+min(len(top), 6) < height {
			card = append(card, note...)
		}
		if !w.toRight {
			card[len(card)-1] = l.hints(in, []hint{{"tab", "to answer"}}, nil)
		}
	}
	space := max(0, height-1-len(card))
	if len(top) > space { // the newest matters more than the start
		if len(card) == 0 && !w.planWaits() && !w.alone() {
			top = append(top[:1:1], top[len(top)-space+1:]...)
		} else {
			top = top[:space]
		}
	}
	return inset(append(append([]string{""}, block(top, in, space)...), card...), 1)
}

func stepMark(l look, s string) span {
	switch s {
	case "done":
		return span{"✓ ", l.good}
	case "running":
		return span{"◐ ", l.info}
	case "skipped":
		return span{"– ", l.dim}
	case "failed", "interrupted":
		return span{"! ", l.attention}
	}
	return span{"○ ", l.dim}
}

// agentTop is everything above a card.
func (w *work) agentTop(m *Model, in int) []string {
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
	}
	if g != nil && g.State == "draft" {
		if !brief {
			title = "Plan"
		}
		if w.planWaits() {
			state = "waiting for you"
		}
	}
	bold := l.bold
	if w.toRight {
		bold = l.key
	}
	out := []string{ends(in, nil, []span{{title, bold}}, []span{{state, l.dim}})}
	add := func(rows ...string) { out = append(out, rows...) }
	if g == nil && w.alone() && !w.asked && !v.Busy {
		add(wrap("There is no brief yet. Press b to say what the agent may do alone.", in, l.dim)...)
		return append(append(out, w.flagLine(l, in)...), w.problem(l, in, "")...)
	}
	if g == nil {
		out = append(out, w.lastAnswer(m, in)...)
		if v.Busy {
			return out
		}
		return append(out, w.flagLine(l, in)...)
	}
	add(wrap(g.Goal, in, l.bold)...)
	add("")
	if brief {
		add(l.fact(in, "Time", span{clock(g.Used.Time), l.plain}, span{" of " + timeText(g.Limits.Time), l.dim}), w.budget(l, in, *g), "")
		if len(g.Plan) > 0 {
			add(l.dim.Render("Plan"))
		}
	}
	for i, s := range g.Plan {
		mark := stepMark(l, string(s.State))
		var right []span
		switch {
		case s.State == "running" && w.stepWaits():
			mark, right = span{"? ", l.attention}, []span{{"waiting for you", l.attention}}
		case len(s.Evidence) > 0:
			right = []span{{app.EvidenceID(s.Evidence[len(s.Evidence)-1]), l.dim}}
		case s.State != "waiting" && s.State != "running" && s.State != "done":
			right = []span{{string(s.State), l.dim}}
		}
		if !w.planWaits() {
			add(ends(in, nil, []span{mark, {s.What, l.plain}}, right))
			continue
		}
		chosen := w.toRight && i == min(w.planAt, len(g.Plan)-1)
		for j, line := range wrap(s.What, in-5, l.plain) {
			number := spaces(2)
			if j == 0 {
				number = itoa(i+1) + " "
			}
			add(l.row(in, chosen, []span{{number, l.dim}, {unstyled(line), l.plain}}, nil))
		}
		if s.Why != "" {
			add(l.under(in, chosen, "  "+s.Why))
		}
	}
	switch {
	case w.planWaits() && brief:
		add("")
		add(wrap("Does this look right? Nothing has been sent yet.", in, l.bold)...)
		add(l.hints(in, []hint{{"^S", "approve plan"}}, nil))
		add(wrap("After that it works alone, and asks nothing.", in, l.dim)...)
	case w.planWaits():
		budget := "up to " + app.Commas(g.Limits.Tokens) + " tokens"
		if g.Limits.Dollars > 0 {
			budget = "up to $" + money(g.Limits.Dollars)
		}
		add("", l.fact(in, "AI budget", span{budget, l.plain}), "")
		add(wrap("Does this look right? Nothing has been sent yet.", in, l.bold)...)
		add(l.hints(in, []hint{{"^S", "approve plan"}}, nil))
		add(wrap("You’ll still be asked before each step that reaches a target.", in, l.dim)...)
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
			add("", l.dim.Render("Press b for a new brief."))
		} else {
			add("", l.dim.Render("Press g for a new goal."))
		}
	case g.State == "stopped":
		add("", l.dim.Render("You ended this goal. Press g for a new one."))
	default:
		add("")
		add(w.lastWords(m, in)...)
		if g.Reason != "" {
			add(wrap("Stands still: "+g.Reason, in, l.attention)...)
		} else if g.State == "draft" {
			add(wrap("There is no plan yet.", in, l.attention)...)
		}
		add(w.problem(l, in, g.Reason)...)
	}
	if brief && w.snap.Away != nil {
		add(w.skippedRows(l, in)...)
	}
	return out
}

// budget is what the agent used of what it may.
func (w *work) budget(l look, in int, g app.Goal) string {
	if g.Limits.Dollars > 0 {
		return l.fact(in, "AI budget", span{"$" + money(g.Used.Dollars), l.plain}, span{" of $" + money(g.Limits.Dollars), l.dim})
	}
	return l.fact(in, "AI tokens", span{app.Commas(g.Used.Tokens), l.plain}, span{" of " + app.Commas(g.Limits.Tokens), l.dim})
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
			return append(out, wrap("Press a to ask about what is selected.", in, l.dim)...)
		}
		return append(out, wrap("Press a to ask about what is selected, or g to give it a goal.", in, l.dim)...)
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
	list := w.suggested()
	if len(list) > 0 {
		add("", l.bold.Render("It suggests"), l.dim.Render("Nothing runs until you start it."))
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
			right = []span{{d.Evidence[0], l.dim}}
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
