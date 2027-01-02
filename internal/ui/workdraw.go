package ui

import (
	"slices"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// firewall says whether the gateway holds tools to the scope.
func (m *Model) firewall() span {
	if m.work != nil {
		if on, _ := m.work.ws.Gateway(); on {
			return span{"firewall on", m.look.good}
		}
	}
	return span{"not enforced", m.look.attention}
}

// offLimits says what happens to an excluded target.
func (m *Model) offLimits(target string) string {
	if m.work != nil && m.work.ws.AlwaysBlocked(target) {
		return "This is always blocked, for you and for the agent."
	}
	return "Rogue refuses any command it sees would touch this."
}

// status is the right side of the header.
func (m *Model) status(w int) []span {
	l := m.look
	mark, host, away := span{"● ", l.good}, span{"this computer", l.dim}, false
	mode := app.Plan
	if m.work != nil {
		if mode = m.work.snap.Mode; mode == app.Learn {
			mode += " · " + app.LevelName(m.work.snap.Level)
		}
		h := m.work.ws.Host()
		if host.text = h.Name; h.Problem != "" {
			mark, host, away = span{"× ", l.attention}, span{h.Name + ", no connection", l.attention}, true
		}
	}
	out := []span{mark, host, {"   ", l.dim}, m.firewall(), {"   ", l.dim}, {caps(mode), l.mark}}
	vpn, broken, has := m.vpnStatus()
	if has {
		out = slices.Insert(out, 5, vpn, span{"   ", l.dim})
	}
	switch {
	case w < twoPanes && away: // a problem comes first
		return out[:2]
	case w < twoPanes && broken:
		return out[5:]
	case w < twoPanes && has:
		return append(out[3:5:5], out[7:]...)
	case w < twoPanes:
		return out[3:]
	}
	return out
}

func (w *work) header(m *Model, width int) []string {
	left := []span{{w.snap.Name, m.look.bold}}
	if w.needsYou() {
		badge := m.look.waits("? waits for you")
		if left = append(left, span{"   ", m.look.dim}, badge); width < twoPanes {
			left = []span{badge}
		}
	}
	right := m.status(width)
	if tabs := m.modeTabs(width, left, right); tabs != nil {
		return m.head(width, left, right[:len(right)-2], tabs...) // they take the place of the mode
	}
	return m.head(width, left, right)
}

func (w *work) draw(m *Model, width, height int) []string {
	l, at := m.look, w.layout(m, width, height)
	rows := w.header(m, width)
	left := func() []string { return w.drawLeft(m, at.Left.W, at.Left.H) }
	centre := func() []string { return w.drawCentre(m, at.Centre.W, at.Centre.H) }
	switch {
	case at.OnePane && at.Right.W > 0:
		rows = append(rows, w.drawRight(m, at.Right.W, at.Right.H)...)
	case at.OnePane && w.inCentre:
		rows = append(rows, centre()...)
	case at.OnePane:
		rows = append(rows, left()...)
	default:
		a, b := left(), centre()
		for i := range a {
			rows = append(rows, a[i]+m.divider(leftEdge)+b[i])
		}
		if at.Right.W > 0 {
			body := rows[len(rows)-len(a):]
			for i, r := range w.drawRight(m, at.Right.W, at.Right.H) {
				if at.RightIsOver {
					body[i] = block([]string{cut(body[i], width-at.Right.W-1, "")}, width-at.Right.W-1, 1)[0]
				}
				body[i] += m.divider(rightEdge) + r
			}
		}
	}
	if w.toRight && w.coaches() {
		return append(rows, l.footer(width, w.coachKeys(), []hint{{"^K", "search"}})...)
	}
	if w.toRight {
		if keys := append(w.aloneKeys(), w.agentKeys()...); w.alone() {
			return append(rows, l.footer(width, append(keys, hint{"tab", "next pane"}, hint{"m", "mode"}), []hint{{"^K", "search"}, {"?", "explain"}})...)
		}
		return append(rows, l.footer(width, append(w.agentKeys(), hint{"tab", "next pane"}, hint{"m", "mode"}), []hint{{"^K", "search"}, {"?", "explain"}})...)
	}
	keys := []hint{{"r", "run"}, {"a", "ask"}, {"f", "new finding"}}
	if at.OnePane {
		if w.inCentre {
			keys = append(keys, hint{"enter", "open"}, hint{"esc", "targets"})
		} else {
			keys = append([]hint{{"enter", "open"}}, keys...)
		}
	} else {
		keys = append(keys, hint{"tab", "next pane"}, hint{"enter", "open"})
	}
	if w.running() {
		keys = append(keys, hint{"x", "stop"})
	}
	if t, ok := w.target(); !ok || t.State == app.Excluded {
		keys = slices.DeleteFunc(keys, func(h hint) bool { return h.key == "r" })
	}
	if at.OnePane && w.running() {
		keys = append([]hint{{"x", "stop"}}, slices.DeleteFunc(keys, func(h hint) bool { return h.key == "x" })...)
	}
	if w.alone() {
		keys = append(w.aloneKeys(), slices.DeleteFunc(keys, func(h hint) bool { return h.key == "x" })...)
	} else if w.assists() {
		keys = append(keys, hint{"g", "goal"})
	}
	if w.learns() {
		keys = slices.Insert(keys, 2, hint{"l", "lessons"})
	}
	if w.result() != "" {
		keys = append([]hint{{"t", "talk about the result"}}, keys...)
	}
	if w.needsYou() && at.OnePane {
		keys = append([]hint{{"tab", "to the agent"}}, keys...)
	}
	keys = append(keys, hint{"i", "import"}, hint{"/", "filter"}, hint{"m", "mode"})
	return append(rows, l.footer(width, keys, []hint{{"^K", "search"}, {"?", "explain"}})...)
}

func (w *work) drawLeft(m *Model, width, height int) []string {
	l := m.look
	lines := w.lines(l)
	targets := len(lines) - len(w.navigation())
	head := []string{"", "  " + block([]string{l.label("Targets")}, width-2, 1)[0]}
	if w.filter.on || w.filter.text() != "" {
		head[1] = "  " + w.filter.draw(l, width-3, "")
	}
	at := w.at(lines)
	room := max(1, height-len(head)-len(w.navigation())-2)
	w.topLeft = window(w.topLeft, min(at, targets-1), targets, room)
	out := head
	draw := func(i int) {
		x := lines[i]
		left := []span{{x.label, l.plain}}
		if x.mark.text != "" {
			left = append([]span{x.mark}, left...)
		}
		if x.target != nil && x.target.State == app.Excluded {
			left[1].style = l.dim
		}
		keys := !w.inCentre && !w.toRight || width == m.w
		out = append(out, l.rowIn(width, i == at, keys, left, []span{{x.right, l.dim}}))
	}
	for i := w.topLeft; i < min(targets, w.topLeft+room); i++ {
		draw(i)
	}
	if targets == 0 {
		out = append(out, paint(width, nil, span{"  nothing here", l.dim}))
	}
	out = append(out, "", "  "+l.label("Case"))
	for i := targets; i < len(lines); i++ {
		draw(i)
	}
	return block(out, width, height)
}

func (w *work) drawCentre(m *Model, width, height int) []string {
	in := 2
	inner := width - 2*in
	bottom := w.jobLine(m, inner)
	room := height - 1 - len(bottom)
	body := append([]string{""}, inset(block(w.centre(m, inner, room), inner, room), in)...)
	return append(block(body, width, height-len(bottom)), inset(bottom, in)...)
}

// jobLine shows what runs now.
func (w *work) jobLine(m *Model, width int) []string {
	l := m.look
	busy := w.jobs(func(j app.Job) bool { return isBusy(j) && j.State != "waiting approval" }) // the agent's pane has that
	if len(busy) == 0 || w.left == navWork {                                                   // which lists them all
		return nil
	}
	j := busy[len(busy)-1] // the oldest
	for _, x := range busy {
		if x.Running {
			j = x
		}
	}
	left := []span{{m.spinner() + " ", l.info}, {jobName(j), l.plain}}
	right := jobTime(m, j) + " · x stop"
	if len(busy) > 1 {
		right = "and " + itoa(len(busy)-1) + " more · " + right
	}
	return []string{l.rule(width), ends(width, nil, left, []span{{right, l.dim}})}
}

func (w *work) centre(m *Model, width, height int) []string {
	l := m.look
	t, ok := w.target()
	if w.left == navWork && w.snap.Away != nil {
		return w.overview(m, width, height)
	}
	if !ok {
		return w.summary(m, width)
	}
	st, sign := l.good, l.scopeMark(t.State).text
	if t.State != app.InScope {
		st = l.attention
	}
	out := []string{ends(width, nil, []span{{t.Name + " ", l.bold}, {sign + " " + t.State, st}}, []span{{lastScan(t, m.opts.Now()), l.dim}}), ""}
	rows := w.rows(l)
	if len(rows) == 0 {
		return append(out, w.empty(m, t, width)...)
	}
	cols, titles := w.columns(t, width)
	out = append(out, l.tableHead(width, cols, titles))
	at := w.rowAt(rows)
	room := max(3, min(len(rows), (height-len(out))/2))
	if t.Kind != app.HostTarget {
		room = max(3, height-len(out)-1)
	}
	w.topCentre = window(w.topCentre, at, len(rows), room)
	for i := w.topCentre; i < min(len(rows), w.topCentre+room); i++ {
		c := rows[i].cells
		chosen := i == at && (w.inCentre || w.row[w.left] != "")
		out = append(out, l.rowIn(width, chosen, w.inCentre && !w.toRight, cells(width-5, cols, c[:min(len(c), len(cols))]...), nil))
	}
	if len(rows) > room {
		out = append(out, l.dim.Render("  "+itoa(at+1)+" of "+itoa(len(rows))))
	}
	if t.Kind == app.HostTarget {
		out = append(out, l.rule(width))
		out = append(out, w.portDetails(m, rows[at].port, width, height-len(out))...)
	}
	return out
}

func (w *work) columns(t app.Target, width int) ([]column, []string) {
	switch t.Kind {
	case app.RangeTarget:
		return []column{{20}, {16}, {0}}, []string{"Host", "Found", ""}
	case app.NameTarget:
		if width < 70 {
			return []column{{8}, {0}}, []string{"Answer", "Page"}
		}
		return []column{{8}, {0}, {width / 4}, {8}}, []string{"Answer", "Page", "Title", "Evidence"}
	}
	if width < 70 {
		return []column{{10}, {9}, {0}, {16}}, []string{"Port", "Service", "Product", "State"}
	}
	return []column{{11}, {12}, {0}, {18}, {9}}, []string{"Port", "Service", "Product", "State", "Evidence"}
}

func (l look) tableHead(w int, cols []column, titles []string) string {
	var c []span
	for _, t := range titles {
		c = append(c, span{low(t), l.dim})
	}
	return paint(w, nil, append([]span{{"   ", l.dim}}, cells(w-5, cols, c...)...)...)
}

// empty says what to do when nothing is known yet.
func (w *work) empty(m *Model, t app.Target, width int) []string {
	l := m.look
	title, help := "Nothing scanned yet", "A service scan shows what’s running here. Press r to run one."
	switch {
	case t.State == app.Excluded:
		title, help = "This is excluded", m.offLimits(t.Name)+" Change that in Scope."
	case t.State == app.NeedsReview:
		title, help = "This is not in your scope", "Nothing runs here without your approval. If your permission covers it, add it in Scope."
	case t.Kind == app.RangeTarget:
		title, help = "No hosts found yet", "Press r to find which addresses answer."
	case t.Kind == app.NameTarget:
		title, help = "No pages seen yet", "Press r to look up its address, or to check a page."
	}
	return append([]string{l.bold.Render(title)}, l.help(help, width)...)
}

func (l look) fact(w int, label string, value ...span) string {
	label = low(label)
	return paint(w, nil, append([]span{{label + spaces(14-cellWidth(label)), l.dim}}, value...)...)
}

func (w *work) portDetails(m *Model, p app.Port, width, height int) []string {
	l := m.look
	title := itoa(p.Number) + " " + p.Product
	if p.Product == "" {
		title = p.Name() + " " + p.Service()
	}
	out := []string{paint(width, nil, span{title, l.bold})}
	out = append(out, l.fact(width, "First seen", span{moment(p.FirstSeen, m.opts.Now()) + " (" + p.FirstIn + ")", l.plain}))
	for _, f := range w.onBoard() {
		if f.Host == p.Host && f.Port == p.Number && f.Protocol == p.Protocol {
			out = append(out, l.fact(width, "Finding", span{f.ID + " " + f.Title + "  ", l.plain}, l.findingState(f)))
		}
	}
	leads := 0
	for _, x := range w.snap.Leads {
		if app.OnPort(x.Site, p) {
			if leads++; leads <= 3 {
				out = append(out, l.fact(width, "Possible", span{x.Title + "  ", l.plain}, span{"not confirmed, " + x.Evidence, l.attention}))
			}
		}
	}
	if leads > 3 {
		out = append(out, l.fact(width, "", span{"and " + itoa(leads-3) + " more", l.dim}))
	}
	pages := 0
	for _, x := range w.snap.Pages {
		if app.OnPort(x.Site, p) {
			if pages++; pages <= 5 {
				out = append(out, l.fact(width, "Page", span{itoa(x.Status) + " ", l.dim}, span{x.URL + "  ", l.plain}, span{x.Title, l.dim}))
			}
		}
	}
	if pages > 5 {
		out = append(out, l.fact(width, "", span{"and " + itoa(pages-5) + " more", l.dim}))
	}
	doc := w.docs[evidenceNumber(p.Evidence)]
	room := height - len(out) - 2
	if w.noted(p) {
		room--
	}
	if room >= 2 && len(doc.Reader) > 0 {
		from := 0
		for i, line := range doc.Reader {
			if strings.HasPrefix(line, p.Name()) {
				from = max(0, i-room/2)
			}
		}
		from = max(0, min(from, len(doc.Reader)-room))
		to := min(len(doc.Reader), from+room)
		where := "lines " + itoa(from+1) + "–" + itoa(to) + " of " + itoa(len(doc.Reader))
		head := []span{{p.Evidence + " ", l.ref}, {w.evidenceTitle(p.Evidence), l.bold}}
		if w.inCentre && !w.toRight { // enter opens it
			head = slices.Insert(head, 1, span{l.sign(opens) + " ", l.accent})
		}
		out = append(out, l.rule(width), ends(width, nil, head, []span{{where, l.dim}}))
		for _, line := range doc.Reader[from:to] {
			if w.noted(p) && strings.HasPrefix(line, p.Name()) {
				bg := lipgloss.NewStyle().Background(l.selected)
				out = append(out, paint(width, &bg, span{line, l.active}))
				continue
			}
			out = append(out, paint(width, nil, span{line, l.plain}))
		}
		if w.noted(p) {
			out = append(out, l.dim.Render("The coach is asking about the highlighted line."))
		}
	}
	return out
}

func (w *work) evidenceTitle(id string) string {
	for _, e := range w.snap.Evidence {
		if e.ID == id {
			return e.Title
		}
	}
	return ""
}

// summary is the middle while one of the case lists is chosen.
func (w *work) summary(m *Model, width int) []string {
	l, s := m.look, w.snap
	line := func(label, text string) string { return l.fact(width, label, span{text, l.plain}) }
	switch w.left {
	case navFindings:
		out := []string{l.label("Findings"), ""}
		for i, name := range app.FindingStates {
			n := 0
			for _, f := range w.onBoard() {
				if f.State == i {
					n++
				}
			}
			out = append(out, line(name, itoa(n)))
		}
		if len(w.onBoard()) == 0 {
			out = append(out, "", l.help("Press f on any port to write the first one.", width)[0])
		}
		return append(out, "", l.todo("", "press enter to open the board", width)[0])
	case navEvidence:
		out := []string{l.label("Evidence"), ""}
		for i, e := range s.Evidence {
			if i == 8 {
				break
			}
			out = append(out, ends(width, nil, []span{{e.ID + "  ", l.ref}, {e.Title + "  ", l.plain}, {e.About, l.dim}}, []span{{moment(e.At, m.opts.Now()), l.dim}}))
		}
		if len(s.Evidence) == 0 {
			out = append(out, l.help("Scan results appear here. Press i to import one.", width)[0])
		}
		return append(out, "", l.todo("", "press enter to open it", width)[0])
	case navTimeline:
		return append([]string{l.label("Timeline"), ""}, append(wrap("What happened in this workspace, day by day, and what each scan saw differently.", width, l.plain), "", l.todo("", "press enter to open it", width)[0])...)
	case navGraph:
		return append([]string{l.label("Graph"), ""}, append(wrap("How the names, machines, services and findings here are connected.", width, l.plain), "", l.todo("", "press enter to open it", width)[0])...)
	case navChecklist:
		return append([]string{l.label("Checklist"), ""}, append(wrap("What to check on each target, and what your case already proves.", width, l.plain), "", l.todo("", "press enter to open it", width)[0])...)
	case navReport:
		return append([]string{l.label("Report"), ""}, append(wrap("What the client gets: your words, and the findings that you confirmed.", width, l.plain), "", l.todo("", "press enter to open it", width)[0])...)
	case navServers:
		return w.drawServers(m, width)
	case navScope:
		return []string{l.label("Scope"), "", line("Version", itoa(int(s.Scope.Version))), line("Permission", s.Scope.Permission), line("When", s.Scope.When),
			line("Goal", s.Goal), line("To review", plural(len(s.Scope.Pending), "address", "addresses")), "", l.todo("", "press enter to open the editor", width)[0]}
	}
	return []string{l.label("Jobs"), "", line("Working", itoa(len(w.jobs(isBusy)))), line("All", itoa(len(s.Jobs))), "", l.todo("", "press enter to open the list", width)[0]}
}

func (l look) findingState(f app.Finding) span {
	return span{strings.ToLower(app.FindingStates[f.State]), [...]lipgloss.Style{l.attention, l.good, l.dim}[f.State]}
}
