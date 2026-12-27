package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// jobs lists what runs, waits and has ended.
type jobs struct {
	chosen int64
	top    int
	open   bool // in a small window: the details
}

func (j *jobs) typing() bool { return false }

func (j *jobs) list(m *Model) []app.Job {
	busy := m.work.jobs(isBusy)
	return append(busy, m.work.jobs(func(x app.Job) bool { return !isBusy(x) })...)
}

func (j *jobs) at(list []app.Job) int {
	for i, x := range list {
		if x.ID == j.chosen {
			return i
		}
	}
	return 0
}

func (j *jobs) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	list := j.list(m)
	if at, ok := move(k, j.at(list), len(list)); ok {
		if len(list) > 0 {
			j.chosen = list[at].ID
		}
		return nil
	}
	if k.String() == "esc" {
		if j.open {
			j.open = false
		} else {
			m.screen = m.work
		}
		return nil
	}
	if len(list) == 0 {
		return nil
	}
	x := list[j.at(list)]
	switch k.String() {
	case "x":
		if isBusy(x) {
			return m.work.askStop(m, []app.Job{x})
		}
	case "enter":
		if m.w < twoPanes && !j.open {
			j.open = true
		} else if len(x.Evidence) > 0 {
			return m.showEvidence(evidenceNumber(x.Evidence[0]))
		}
	case "r":
		if !isBusy(x) {
			return m.tryJob(x) // checked and shown again before it runs
		}
	}
	return nil
}

func jobMark(l look, m *Model, x app.Job) span {
	switch {
	case x.Running:
		return span{m.spinner() + " ", l.info}
	case x.State == "waiting approval":
		return span{"? ", l.attention}
	case x.Waiting:
		return span{"○ ", l.dim}
	case x.State == "done":
		return span{"✓ ", l.good}
	}
	return span{"! ", l.attention}
}

func jobName(x app.Job) string {
	if x.About == "" || x.Title == "Command" {
		if x.Call {
			return x.Title
		}
		return x.Title + " " + codes(x.Command)
	}
	return x.Title + " on " + x.About
}

func jobTime(m *Model, x app.Job) string {
	switch {
	case x.Running:
		return clock(m.opts.Now().Sub(x.Started))
	case x.Started.IsZero() || x.Ended.IsZero():
		return ""
	}
	return clock(x.Ended.Sub(x.Started))
}

func (j *jobs) draw(m *Model, w, h int) []string {
	l, list := m.look, j.list(m)
	running, waiting := len(m.work.jobs(isRunning)), len(m.work.jobs(isBusy))
	rows := append(m.work.header(m, w), l.tabs(w, "Jobs", nil, 0, itoa(running)+" running, "+itoa(waiting-running)+" waiting")...)
	body := h - len(rows) - 2
	keys := []hint{{"↑↓", "choose"}}
	if len(list) == 0 {
		rows = append(rows, inset(block([]string{"", l.bold.Render("Nothing has run yet"), l.dim.Render("Choose a target and press r.")}, w-4, body), 2)...)
		return append(rows, l.footer(w, nil, []hint{{"^K", "search"}, {"esc", "back"}})...)
	}
	x := list[j.at(list)]
	rows = append(rows, l.split(w, body, w/2, j.open, func(w, h int) []string { return j.drawList(m, list, w, h) }, func(w, h int) []string { return j.drawJob(m, x, w, h) })...)
	if isBusy(x) {
		keys = append(keys, hint{"x", "stop"})
	} else {
		if w < twoPanes && !j.open {
			keys = append(keys, hint{"enter", "details"})
		} else if len(x.Evidence) > 0 {
			keys = append(keys, hint{"enter", "evidence"})
		}
		keys = append(keys, hint{"r", "run again"})
	}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (j *jobs) drawList(m *Model, list []app.Job, w, h int) []string {
	l := m.look
	out := []string{""}
	at := j.at(list)
	room := max(1, h-3)
	j.top = window(j.top, at, len(list), room)
	for i := j.top; i < min(len(list), j.top+room); i++ {
		x := list[i]
		right := jobTime(m, x)
		if x.State != "done" && !x.Running {
			right = x.State
		}
		out = append(out, l.row(w, i == at, []span{jobMark(l, m, x), {jobName(x), l.plain}}, []span{{right, l.dim}}))
	}
	return append(block(out, w, h-1), l.dim.Render(" 3 can run at once on "+m.work.ws.Host().Name))
}

func (j *jobs) drawJob(m *Model, x app.Job, w, h int) []string {
	l := m.look
	out := append([]string{""}, wrap(jobName(x), w, l.bold)...)
	out = append(out, wrapCommand(x.Command, w, l.dim)...)
	out = append(out, "", l.fact(w, "Started by", span{x.By, l.plain}), l.fact(w, "Runs on", span{x.Host, l.plain}), l.fact(w, "State", span{x.State, l.plain}))
	if x.Reason != "" {
		out = append(out, wrap(sentence(x.Reason), w, l.attention)...)
	}
	if len(x.Reaches) > 0 {
		out = append(out, l.fact(w, "Reaches", span{few(x.Reaches), l.plain}))
	}
	if t := jobTime(m, x); t != "" {
		out = append(out, l.fact(w, "Time", span{t + " of at most " + clock(x.Limit), l.plain}))
	}
	if len(x.Blocked) > 0 {
		out = append(out, l.fact(w, "Blocked", span{few(x.Blocked), l.attention}), l.fact(w, "", span{"what did not answer there was not tested", l.dim}))
	}
	if len(x.Evidence) > 0 {
		out = append(out, l.fact(w, "Evidence", span{strings.Join(x.Evidence, ", "), l.plain}))
	}
	if tail := m.work.tails[x.ID]; len(tail) > 0 && isBusy(x) {
		out = append(out, l.rule(w), l.bold.Render("Latest output"))
		room := max(1, h-len(out)-1)
		for _, line := range tail[max(0, len(tail)-room):] {
			out = append(out, paint(w, nil, span{line, l.plain}))
		}
	}
	if x.Running {
		text := "Closing Rogue stops it. What it found is kept."
		if m.work.ws.Host().Remote && !x.Call {
			text = "It goes on for a while if you close Rogue."
		}
		out = append(block(out, w, h-1), paint(w, nil, span{text, l.dim}))
	}
	return out
}
