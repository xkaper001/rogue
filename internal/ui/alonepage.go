package ui

import (
	"strings"

	"github.com/xkaper001/rogue/internal/app"
)

// alonePage is the top of the overview in Auto: the goal, what is used of the
// brief, the steps and what waits. It takes only the lines that are left, so that
// it never pushes out what stands below it.
func (w *work) alonePage(m *Model, width, room int) []string {
	if width < 48 { // a narrow centre: the pane beside it says the same
		return nil
	}
	l, g := m.look, *w.snap.Work
	title := "Brief"
	if w.agent.Busy {
		title = "Working alone"
	}
	head := []string{paint(width, nil, span{caps(title) + "   ", l.plain}, span{g.Goal, l.dim}), ""}
	var bars, line, waits []string
	if g.Brief != nil {
		bars = append(w.used(m, width, g, true), "")
	}
	if line = l.trail(g.Plan, width); line != nil {
		line = append(line, "")
	}
	if n := len(w.snap.Away.Findings); n > 0 {
		text := []span{l.waits(itoa(n) + " TO REVIEW"), {"  " + map[bool]string{true: "a finding waits", false: "findings wait"}[n == 1] + " for you.", l.dim}}
		if w.left == navWork && !w.inCentre && !w.toRight { // enter opens them
			text = append(text, span{" " + l.sign(arrow), l.accent}, span{" press enter to read " + map[bool]string{true: "it.", false: "them."}[n == 1], l.plain})
		}
		waits = append(waits, paint(width, nil, text...))
	}
	if list := w.skipped(); len(list) > 0 {
		waits = append(waits, paint(width, nil, span{plural(len(list), "step", "steps") + " skipped, for you to decide.", l.dim}))
	}
	if len(waits) > 0 {
		waits = append(waits, "")
	}
	for _, parts := range [][][]string{{head, bars, line, waits}, {head, bars, waits}, {head, bars}, {head}} {
		var out []string
		for _, p := range parts {
			out = append(out, p...)
		}
		if len(out) <= room {
			return out
		}
	}
	return nil
}

// trail draws steps along a line, with their names below: those that are over and
// the one that is open. What may come later is not known, so it is not drawn.
func (l look) trail(plan []app.PlanStep, w int) []string {
	const least, most = 14, 24
	var steps []app.PlanStep
	for _, s := range plan {
		if s.State != "waiting" {
			steps = append(steps, s)
		}
	}
	steps = steps[max(0, len(steps)-max(1, w/least)):] // the newest
	if len(steps) == 0 {
		return nil
	}
	size := min(most, w/len(steps))
	var dots, names []span
	for i, s := range steps {
		mark := stepMark(l, string(s.State))
		mark.text = strings.TrimRight(mark.text, " ")
		to := span{strings.Repeat("━", size-1), l.accent}
		if i == len(steps)-1 {
			to.text = spaces(size - 1)
		}
		dots = append(dots, mark, to)
		names = append(names, cells(size, []column{{0}}, span{s.What, l.dim})...)
	}
	return []string{paint(w, nil, dots...), paint(w, nil, names...)}
}
