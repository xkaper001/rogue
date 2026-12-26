package ui

import (
	"context"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// work is the open workspace and its main screen.
type work struct {
	ws    *app.Workspace
	snap  *app.Snapshot
	ctx   context.Context
	stop  context.CancelFunc
	tails map[int64][]string
	docs  map[int64]app.Document
	stale bool // loading again is needed once this one is done
	loads bool

	// The selection is kept by name, so that new data never moves it.
	left      string // a target, or one of the case lists
	row       map[string]string
	inCentre  bool
	topLeft   int
	topCentre int
	filter    filter

	agent     app.AgentView
	card      stepCard
	planAt    int // in a plan, or in what the agent suggests
	planSince time.Time
	asked     bool // the agent has a pane in Direct
	toRight   bool // it has the keys
	chat      app.Chat
	chatOf    string
	chats     bool // it is kept up to date
	coach     coach
}

// The lists under "Case".
const (
	navFindings = "Findings"
	navEvidence = "Evidence"
	navScope    = "Scope"
	navVPN      = "VPN"
	navJobs     = "Jobs"
)

// navigation leaves out the VPN if there is none. Search can add one.
func (w *work) navigation() []string {
	if w.snap.VPN == nil {
		return []string{navFindings, navEvidence, navScope, navJobs}
	}
	return []string{navFindings, navEvidence, navScope, navVPN, navJobs}
}

func newWork(m *Model, ws *app.Workspace, snap *app.Snapshot) *work {
	w := &work{ws: ws, snap: snap, tails: map[int64][]string{}, docs: map[int64]app.Document{}, row: map[string]string{}}
	w.ctx, w.stop = context.WithCancel(m.ctx)
	w.agent, w.chats, w.planSince = ws.Agent(), snap.Mode == app.Assist, m.opts.Now()
	if len(snap.Targets) > 0 {
		w.left = "target " + snap.Targets[0].Name
	} else {
		w.left = navScope
	}
	return w
}

func (w *work) begin(m *Model) tea.Cmd {
	cmd := w.follow(m)
	w.toRight = w.learns() && w.snap.Lesson != nil && !w.snap.Lesson.Over
	if !w.chats {
		return tea.Batch(cmd, w.listen(m))
	}
	return tea.Batch(cmd, w.listen(m), w.readChat(m, ""))
}

// listen waits for the next change.
func (w *work) listen(m *Model) tea.Cmd {
	return tea.Batch(w.excerpt(m), func() tea.Msg {
		u, ok := w.ws.Next(w.ctx)
		if !ok {
			return nil
		}
		return then(func(m *Model) tea.Cmd { return w.changed(m, u) })
	})
}

func (w *work) changed(m *Model, u app.Update) tea.Cmd {
	if m.work != w {
		return nil
	}
	cmds := []tea.Cmd{w.listen(m)}
	w.agentSays(m, u.Agent)
	for id, lines := range u.Tails {
		w.tails[id] = lines
	}
	for _, n := range u.Notes {
		if n.Text == app.VPNIsUp {
			cmds = append(cmds, m.say(sentence(n.Text)+"."))
			continue
		}
		text := sentence(n.Text)
		if n.Action != 0 {
			text = w.jobName(n.Action) + ": " + n.Text
		}
		cmds = append(cmds, m.tell(text, true))
	}
	for _, e := range u.Ended {
		delete(w.tails, e.Action)
		if e.State == "done" {
			cmds = append(cmds, m.say(w.jobName(e.Action)+" is done."))
		} else {
			cmds = append(cmds, m.tell(w.jobName(e.Action)+" "+e.State+": "+e.Reason, true))
		}
	}
	if u.Reload {
		cmds = append(cmds, w.reload(m))
	}
	return tea.Batch(cmds...)
}

func (w *work) jobName(id int64) string {
	for _, j := range w.snap.Jobs {
		if j.ID == id {
			return jobName(j)
		}
	}
	return "The action"
}

func (w *work) reload(m *Model) tea.Cmd {
	if w.loads {
		w.stale = true
		return nil
	}
	w.loads, w.stale = true, false
	return task(m, w.ws.Load, func(m *Model, s *app.Snapshot, err error) tea.Cmd {
		w.loads = false
		if m.work != w {
			return nil
		}
		if err != nil {
			return m.problem(err)
		}
		if waited := w.planWaits(); s.Work != nil {
			old := w.snap.Work
			if w.snap = s; w.planWaits() && (!waited || old == nil || !samePlan(old.Plan, s.Work.Plan)) {
				w.planSince = m.opts.Now()
			}
		}
		w.snap = s
		next := w.follow(m)
		if w.stale {
			return tea.Batch(next, w.reload(m))
		}
		if w.chats {
			return tea.Batch(next, w.excerpt(m), w.readChat(m, w.chatOf))
		}
		return tea.Batch(next, w.excerpt(m))
	})
}

func samePlan(a, b []app.PlanStep) bool {
	return slices.EqualFunc(a, b, func(x, y app.PlanStep) bool { return x.ID == y.ID && x.What == y.What })
}

// change does something to the case, then loads it again.
func (m *Model) change(f func(context.Context) error, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	return do(m, f, func(m *Model) tea.Cmd {
		if m.work != w {
			return nil
		}
		cmd := w.reload(m)
		if next != nil {
			cmd = tea.Batch(cmd, next(m))
		}
		return cmd
	})
}

func (w *work) jobs(keep func(app.Job) bool) (out []app.Job) {
	for _, j := range w.snap.Jobs {
		if keep(j) {
			out = append(out, j)
		}
	}
	return out
}

func isRunning(j app.Job) bool { return j.Running }
func isBusy(j app.Job) bool    { return j.Running || j.Waiting }

func (w *work) running() bool { return slices.ContainsFunc(w.snap.Jobs, isRunning) }

// working also counts the agent.
func (w *work) working() bool { return w.agent.Busy || w.coach.waits || w.running() }

// line is a row of the list on the left.
type line struct {
	id, label, right string
	mark             span
	target           *app.Target
}

func (w *work) lines(l look) []line {
	var out []line
	for i := range w.snap.Targets {
		t := &w.snap.Targets[i]
		if !w.filter.match(t.Name) {
			continue
		}
		x := line{id: "target " + t.Name, label: t.Name, target: t, mark: span{"● ", l.good}}
		switch t.State {
		case app.Excluded:
			x.mark, x.right = span{"× ", l.attention}, "excluded"
		case app.NeedsReview:
			x.mark, x.right = span{"◌ ", l.attention}, "review"
		default:
			if t.Kind == app.HostTarget {
				x.right = itoa(t.Open)
			}
		}
		out = append(out, x)
	}
	for _, n := range w.navigation() {
		x := line{id: n, label: n}
		switch n {
		case navFindings:
			x.right = itoa(len(w.onBoard()))
		case navEvidence:
			x.right = itoa(len(w.snap.Evidence))
		case navScope:
			if n := len(w.snap.Scope.Pending); n > 0 {
				x.right = itoa(n) + " to review"
			}
		case navVPN:
			x.right = w.ws.VPNNow().State
		case navJobs:
			if n := len(w.jobs(isBusy)); n > 0 {
				x.right = itoa(n) + " working"
			}
		}
		out = append(out, x)
	}
	return out
}

func (w *work) onBoard() (out []app.Finding) {
	for _, f := range w.snap.Findings {
		if !f.Discarded {
			out = append(out, f)
		}
	}
	return out
}

func (w *work) at(lines []line) int {
	return max(0, slices.IndexFunc(lines, func(x line) bool { return x.id == w.left }))
}

func (w *work) target() (app.Target, bool) {
	for _, t := range w.snap.Targets {
		if "target "+t.Name == w.left {
			return t, true
		}
	}
	return app.Target{}, false
}

func (w *work) typing() bool { return w.filter.on || w.coachField() != nil }

func (w *work) paste(_ *Model, s string) tea.Cmd {
	if f := w.coachField(); f != nil && !w.coach.waits {
		f.paste(s)
	}
	return nil
}

func (w *work) point(m *Model, x int) {
	l := w.layout(m.w, m.h)
	if w.toRight = l.Right.W > 0 && x >= l.Right.X; !l.OnePane && !w.toRight {
		w.inCentre = x >= l.Centre.X
	}
}

func (w *work) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	lines := w.lines(m.look)
	if w.filter.on {
		w.filter.key(k)
		if lines = w.lines(m.look); len(lines) > 0 {
			w.left = lines[w.at(lines)].id
		}
		return nil
	}
	rows := w.rows(m.look)
	switch k.String() {
	case "tab", "shift+tab":
		w.nextPane(m, len(rows) > 0, k.String() == "tab")
		return nil
	}
	if w.toRight && w.coaches() {
		if cmd, used := w.coachKey(m, k); used {
			return cmd
		}
	}
	switch k.String() {
	case "a":
		return m.askAgent()
	case "l":
		return m.openLessons()
	case "g":
		return m.giveGoal()
	case "m":
		return m.chooseMode()
	case "c":
		t, _, _ := w.about()
		if t.State == app.Excluded || w.toRight && w.chatOf == "" {
			t.Name = ""
		}
		return m.openChat(t.Name)
	}
	if w.toRight && !w.coaches() {
		if cmd, used := w.rightKey(m, k); used {
			return cmd
		}
	}
	switch k.String() {
	case "esc":
		w.filter.clear()
		w.inCentre = false
		return nil
	case "/":
		w.inCentre = false
		w.filter.start(m.look)
		return nil
	case "enter":
		return w.enter(m, rows)
	case "r":
		return w.runMenu(m)
	case "f":
		return m.newFinding(w.about())
	case "x":
		return w.askStop(m, w.jobs(isBusy))
	case "i":
		return m.importScan()
	}
	if w.inCentre && len(rows) > 0 {
		if at, ok := move(k, w.rowAt(rows), len(rows)); ok {
			w.row[w.left] = rows[at].id
		}
		return w.excerpt(m)
	}
	if at, ok := move(k, w.at(lines), len(lines)); ok {
		w.left, w.topCentre = lines[at].id, 0
	}
	return w.excerpt(m)
}

// nextPane goes round: the list, the middle, the agent.
func (w *work) nextPane(m *Model, centre, forward bool) {
	panes := []int{0}
	if centre {
		panes = append(panes, 1)
	}
	if w.hasRight() {
		panes = append(panes, 2)
	}
	now := 0
	if w.toRight {
		now = 2
	} else if w.inCentre {
		now = 1
	}
	by := 1
	if !forward {
		by = len(panes) - 1
	}
	now = panes[(max(0, slices.Index(panes, now))+by)%len(panes)]
	if w.toRight = now == 2; w.toRight {
		w.card.since, w.planSince = m.opts.Now(), m.opts.Now()
	} else {
		w.inCentre = now == 1
	}
}

func (w *work) enter(m *Model, rows []row) tea.Cmd {
	if w.inCentre {
		if len(rows) == 0 {
			return nil
		}
		x := rows[w.rowAt(rows)]
		if x.target != "" {
			w.left, w.inCentre = "target "+x.target, true
			return w.excerpt(m)
		}
		if n := evidenceNumber(x.evidence); n != 0 {
			return m.showEvidence(n)
		}
		return nil
	}
	switch w.left {
	case navFindings:
		m.screen = &findings{}
	case navEvidence:
		return m.showEvidence(0)
	case navScope:
		m.screen = &scopeEditor{}
	case navVPN:
		return m.openVPN()
	case navJobs:
		m.screen = &jobs{}
	default:
		w.inCentre = len(rows) > 0 || m.w < twoPanes
	}
	return nil
}

// row is a line of the table in the middle.
type row struct {
	id       string
	cells    []span
	evidence string
	port     app.Port
	target   string // the host this row stands for
}

func (w *work) rowAt(rows []row) int {
	return max(0, slices.IndexFunc(rows, func(r row) bool { return r.id == w.row[w.left] }))
}

func (w *work) portStyle(l look, state string) span {
	switch state {
	case "newly open":
		return span{state, l.attention}
	}
	return span{state, l.dim}
}

// rows is what the table shows for the chosen target.
func (w *work) rows(l look) []row {
	t, ok := w.target()
	if !ok {
		return nil
	}
	var out []row
	switch t.Kind {
	case app.HostTarget:
		for _, p := range w.snap.Ports {
			if p.Host != t.Name {
				continue
			}
			st := l.plain
			if !p.IsOpen() || p.State == "last seen open" {
				st = l.dim
			}
			product := p.Product
			if product == "" {
				product = "not identified"
			}
			out = append(out, row{id: p.Name(), port: p, evidence: p.Evidence,
				cells: []span{{p.Name(), st}, {p.Service(), st}, {product, st}, w.portStyle(l, p.State), {p.Evidence, l.dim}}})
		}
	case app.RangeTarget:
		for _, h := range w.snap.Targets {
			if h.Kind == app.HostTarget && h.State != app.Excluded && app.Within(h.Name, t.Name) {
				out = append(out, row{id: h.Name, target: h.Name,
					cells: []span{{h.Name, l.plain}, {plural(h.Open, "open port", "open ports"), l.dim}, {lastScan(h, time.Time{}), l.dim}}})
			}
		}
	default:
		for _, p := range w.snap.Pages {
			if app.SameSite(p.Site, t) && !slices.ContainsFunc(out, func(r row) bool { return r.id == p.URL }) {
				out = append(out, row{id: p.URL, evidence: p.Evidence, cells: []span{{itoa(p.Status), l.dim}, {p.URL, l.plain}, {p.Title, l.dim}, {p.Evidence, l.dim}}})
			}
		}
	}
	return out
}

func lastScan(t app.Target, now time.Time) string {
	if t.LastScan.IsZero() {
		return ""
	}
	if now.IsZero() {
		return "scanned"
	}
	return "Last scan " + ago(t.LastScan, now)
}

// about is what a new finding or an action is about.
func (w *work) about() (t app.Target, p app.Port, evidence string) {
	t, _ = w.target()
	if rows := w.rows(look{}); len(rows) > 0 && (w.inCentre || t.Kind == app.HostTarget && w.row[w.left] != "") {
		r := rows[w.rowAt(rows)]
		return t, r.port, r.evidence
	}
	return t, app.Port{}, ""
}

func (w *work) askStop(m *Model, busy []app.Job) tea.Cmd {
	switch len(busy) {
	case 0:
		return m.say("Nothing is running.")
	case 1:
		j := busy[0]
		return m.ask(question{title: "Stop " + jobName(j) + "?", help: "What arrived so far is kept and marked incomplete.", yes: "Stop", no: "Keep running",
			then: func(m *Model) tea.Cmd {
				return m.change(func(ctx context.Context) error { return w.ws.Stop(ctx, j.ID) }, nil)
			}})
	}
	m.screen = &jobs{}
	return m.say("Several actions are working. Choose one, then press x.")
}

// excerpt reads the evidence behind the chosen port, once.
func (w *work) excerpt(m *Model) tea.Cmd {
	_, _, id := w.about()
	n := evidenceNumber(id)
	if _, known := w.docs[n]; n == 0 || known {
		return nil
	}
	w.docs[n] = app.Document{}
	return task(m, func(ctx context.Context) (app.Document, error) { return w.ws.Read(ctx, n) }, func(_ *Model, d app.Document, _ error) tea.Cmd {
		w.docs[n] = d // an error shows when the evidence itself is opened
		return nil
	})
}

func evidenceNumber(id string) (n int64) {
	for _, r := range strings.TrimPrefix(id, "E-") {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int64(r-'0')
	}
	return n
}
