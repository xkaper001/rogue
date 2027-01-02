package ui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// quiet is how long nobody pressed a key before Rogue thinks they are away.
const quiet = time.Minute

// away shows what an agent did while nobody watched.
type away struct {
	goal    app.Goal
	what    app.Away
	gone    time.Duration // 0 if nobody knows
	since   time.Time     // of the last key before
	at      int
	ended   time.Time // 0 if nobody knows
	opened  time.Time
	touched bool // the first key only says that somebody is back
}

type awayLine struct {
	title, help string
	open        func(*Model) tea.Cmd
}

// back shows the results if nobody has seen them.
func (w *work) back(m *Model) tea.Cmd {
	return w.unseen(m, away{opened: m.opts.Now(), touched: true})
}

// stopped decides, once the agent stands still, whether anybody saw it.
func (w *work) stopped(m *Model) tea.Cmd {
	s, now := w.snap, m.opts.Now()
	if now.Sub(m.touched) < quiet {
		return do(m, func(ctx context.Context) error { return w.ws.Seen(ctx, s) }, nil)
	}
	return w.unseen(m, away{since: m.touched, ended: now, opened: now})
}

// unseen shows a, unless there is nothing new. It may also have been only an
// answer that ended.
func (w *work) unseen(m *Model, a away) tea.Cmd {
	s := w.snap
	return task(m, func(ctx context.Context) (bool, error) { return w.ws.Unseen(ctx, s) }, func(m *Model, yes bool, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if yes {
			a.goal, a.what = *s.Work, *s.Away
			m.push(&a)
		}
		return nil
	})
}

func (a *away) typing() bool { return false }
func (a *away) width() int   { return 72 }

func (a *away) lines() (out []awayLine) {
	add := func(n int, one, many string, names []string, open func(*Model) tea.Cmd) {
		if n > 0 {
			if len(names) > 3 {
				names = append(names[:3:3], "and "+itoa(len(names)-3)+" more")
			}
			out = append(out, awayLine{plural(n, one, many), strings.Join(names, ", "), open})
		}
	}
	var levels, services, skipped, blocked []string
	for _, c := range app.Severities {
		n := 0
		for _, f := range a.what.Findings {
			if f.Severity == c.Value {
				n++
			}
		}
		if n > 0 {
			levels = append(levels, itoa(n)+" "+strings.ToLower(c.Label))
		}
	}
	for _, p := range a.what.Services {
		services = append(services, app.Where(p))
	}
	for _, j := range a.what.Skipped {
		skipped = append(skipped, stepName(j))
	}
	connections := 0
	for _, j := range a.what.Blocked {
		connections += len(j.Blocked)
		blocked = append(blocked, j.Blocked...)
	}
	add(len(a.what.Findings), "finding to review", "findings to review", levels, func(m *Model) tea.Cmd { m.screen = &findings{}; return nil })
	add(len(a.what.Services), "new service", "new services", services, func(m *Model) tea.Cmd {
		w := m.work
		m.screen, w.left, w.toRight, w.inCentre = w, "target "+a.what.Services[0].Host, false, true
		return w.excerpt(m)
	})
	add(len(a.what.Skipped), "skipped step for you to decide", "skipped steps for you to decide", skipped, func(m *Model) tea.Cmd {
		if !m.work.alone() {
			m.screen = &jobs{}
			return nil
		}
		m.screen, m.work.toRight, m.work.planAt = m.work, true, 0
		return nil
	})
	add(connections, "blocked connection", "blocked connections", blocked, func(m *Model) tea.Cmd { m.screen = &jobs{}; return nil })
	return out
}

func (a *away) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if !a.touched {
		a.touched, a.gone = true, m.opts.Now().Sub(a.since)
		return nil
	}
	if tooEarly(m, a.opened) {
		return nil
	}
	list, w := a.lines(), m.work
	if at, ok := move(k, a.at, len(list)); ok {
		a.at = max(0, at)
		return nil
	}
	seen := func() tea.Cmd {
		m.pop()
		s := w.snap
		return do(m, func(ctx context.Context) error { return w.ws.Seen(ctx, s) }, nil)
	}
	switch k.String() {
	case "esc":
		return seen()
	case "enter":
		cmd := seen()
		if len(list) > 0 {
			cmd = tea.Batch(cmd, list[a.at].open(m))
		}
		return cmd
	}
	return nil
}

func usedText(g app.Goal) string {
	cost := app.Commas(g.Used.Tokens) + " tokens"
	if g.Limits.Dollars > 0 {
		cost = "$" + money(g.Used.Dollars)
	}
	return clock(g.Used.Time) + " and " + cost
}

func (a *away) draw(m *Model, w int) []string {
	l, g := m.look, a.goal
	gone, at := a.gone, ""
	if !a.touched {
		gone = m.opts.Now().Sub(a.since)
	}
	long := ""
	if gone > 0 {
		long = clock(gone)
	}
	if !a.ended.IsZero() {
		at = " at " + a.ended.Local().Format("15:04")
	}
	said := "The agent finished its brief" + at + "."
	if g.State != "done" {
		said = "The agent stopped" + at + ": " + g.Reason + "."
	}
	out := append([]string{ends(w, nil, []span{{caps("While you were away"), l.plain}}, []span{{long, l.dim}})}, wrap(said+" It used "+usedText(g)+".", w, l.plain)...)
	out = append(out, "")
	list := a.lines()
	for i, x := range list {
		out = append(out, l.row(w, i == a.at, []span{{x.title, l.plain}}, nil), l.under(w, i == a.at, x.help))
	}
	if len(list) == 0 {
		out = append(out, l.dim.Render("There is nothing new to look at."))
	}
	keys := []hint{{"enter", "review"}, {"↑↓", "choose"}}
	if len(list) == 0 {
		keys = keys[:0]
	}
	return append(out, "", l.dim.Render("Everything is saved on this computer."), "", l.hints(w, keys, []hint{{"esc", "close"}}))
}

// overview is the middle while the agent works alone.
func (w *work) overview(m *Model, width, height int) []string {
	l, s := m.look, w.snap
	head := func(title, right string) string {
		return ends(width, nil, []span{{caps(title), l.plain}}, []span{{right, l.dim}})
	}
	running := w.jobs(isRunning)
	out := []string{head("Running now", plural(len(running), "job", "jobs")+" on "+w.ws.Host().Name)}
	for _, j := range running {
		out = append(out, ends(width, nil, []span{{m.spinner() + " ", l.info}, {jobName(j), l.plain}}, []span{{jobTime(m, j), l.dim}}))
	}
	if len(running) == 0 {
		out = append(out, l.dim.Render("No tool runs just now."))
	}
	out = append(out, l.rule(width), head("Findings to review", "you confirm what is real"))
	for i, f := range s.Away.Findings {
		if i == 4 {
			out = append(out, l.dim.Render("and "+itoa(len(s.Away.Findings)-i)+" more. Enter opens the board."))
			break
		}
		out = append(out, paint(width, nil, span{f.ID + " ", l.dim}, span{f.Title, l.plain}),
			paint(width, nil, span{spaces(cellWidth(f.ID)+1) + f.Where() + " · " + evidenceNames(f.Evidence) + " · suggested severity: " + f.Severity, l.dim}))
	}
	if len(s.Away.Findings) == 0 {
		out = append(out, l.dim.Render("The agent wrote none so far."))
	}
	out = append(out, l.rule(width), l.label("Recent activity"))
	for _, j := range s.Jobs { // newest first
		if len(out) >= height {
			break
		}
		if j.Goal != s.Work.ID || isBusy(j) {
			continue
		}
		text := jobName(j)
		switch j.State {
		case "done":
		case "skipped", "refused":
			text = "Skipped " + stepName(j) + ": " + j.Reason
		default:
			text += ", " + j.State
		}
		var right []span
		if len(j.Evidence) > 0 {
			right = []span{{j.Evidence[0], l.ref}}
		}
		out = append(out, ends(width, nil, []span{{j.Ended.Local().Format("15:04") + "  ", l.dim}, {text, l.plain}}, right))
	}
	return append(w.alonePage(m, width, height-len(out)), out...)
}

// skippedRows lists what the agent left for the operator.
func (w *work) skippedRows(l look, in int) []string {
	list := w.skipped()
	var out []string
	if len(list) > 0 {
		out = append(out, "", l.label("Skipped for you to decide"))
	}
	for i, j := range list {
		chosen := w.toRight && i == min(w.planAt, len(list)-1)
		out = append(out, l.row(in, chosen, []span{{stepName(j), l.plain}}, nil))
		for _, line := range wrap(sentence(j.Reason), in-4, l.dim) {
			out = append(out, l.under(in, chosen, unstyled(line)))
		}
	}
	return append(append(out, ""), wrap("Anything outside the brief is skipped, never tried.", in, l.dim)...)
}

func (w *work) skipped() []app.Job {
	if w.snap.Away == nil || !w.alone() {
		return nil
	}
	return w.snap.Away.Skipped
}

// stepName is jobName without the word command, where the command says enough.
func stepName(j app.Job) string {
	if j.Title == "Command" {
		return codes(j.Command)
	}
	return jobName(j)
}
