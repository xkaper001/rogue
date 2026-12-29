package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// edgeName says which pane a line between two panes sets the width of.
type edgeName int

const (
	noEdge edgeName = iota
	leftEdge
	rightEdge
	listEdge
)

// edge is a line between two panes that can be moved.
type edge struct {
	name             edgeName
	x, top           int // the column, and the first row of the content
	now, least, most int // how wide its pane is, and may be
	keys             int // 1 if its pane has the keys, -1 if the one on the other side has
}

// movable is a screen with panes that can be made wider.
type movable interface{ edges(m *Model) []edge }

// panes is how wide the panes are, and the line that is held.
type panes struct {
	wide   widths
	kept   widths // what the settings say, as far as Rogue knows
	saving bool
	newest int // key that changed a width

	held  edgeName
	at    int  // the newest column of the pointer
	waits bool // for the next frame, before the line moves again

	same  bool      // this message changed nothing that shows
	shown *tea.View // the last picture, while it is still right
}

const (
	step      = 2
	dragFrame = 16 * time.Millisecond
)

func (s *widths) of(name edgeName) *int {
	switch name {
	case leftEdge:
		return &s.left
	case rightEdge:
		return &s.right
	}
	return &s.list
}

// useSizes takes the widths from the settings, but never over a newer wish.
func (m *Model) useSizes(p app.Preferences) {
	if m.saving {
		return
	}
	known := func(w app.Width, least int) int {
		if int(w) < least {
			return 0
		}
		return int(w)
	}
	saved := widths{known(p.Left, leastLeft), known(p.Right, leastRight), known(p.List, leastLeft)}
	if m.wide == m.kept && m.held == noEdge {
		m.wide = saved
	}
	m.kept = saved
}

// save writes the widths that count now. It is for a command, not for Update.
func (m *Model) save(s widths) func() error {
	return func() error {
		return m.app.SetPreferences(func(p *app.Preferences) {
			p.Left, p.Right, p.List = app.Width(s.left), app.Width(s.right), app.Width(s.list)
		})
	}
}

// keepSizes saves the widths if they changed. One save ends before the next
// begins, so that an old one never wins.
func (m *Model) keepSizes() tea.Cmd {
	if m.saving || m.wide == m.kept {
		return nil
	}
	m.saving = true
	now := m.wide
	save := m.save(now)
	return func() tea.Msg {
		err := save()
		return then(func(m *Model) tea.Cmd {
			m.saving, m.kept = false, now // after an error too, or it would never end
			if err != nil {
				return m.problem(err)
			}
			if m.held != noEdge {
				return nil
			}
			return m.keepSizes()
		})
	}
}

// quitSaved ends the program, after the last key was saved.
func (m *Model) quitSaved() tea.Cmd {
	if m.wide == m.kept {
		return tea.Quit
	}
	save := m.save(m.wide)
	return func() tea.Msg {
		_ = save() // nobody is there to read why
		return tea.Quit()
	}
}

func (m *Model) edges() []edge {
	if s, ok := m.screen.(movable); ok && m.top() == nil && m.busy == "" {
		return s.edges(m)
	}
	return nil
}

func (m *Model) edge(name edgeName) (edge, bool) {
	for _, e := range m.edges() {
		if e.name == name {
			return e, true
		}
	}
	return edge{}, false
}

// divider draws the line between two panes. It lights up while it is held.
func (m *Model) divider(name edgeName) string {
	if m.held == name {
		return m.look.key.Render("│")
	}
	return m.look.line.Render("│")
}

// grab takes the line under the pointer, if there is one.
func (m *Model) grab(msg tea.MouseClickMsg) tea.Cmd {
	cmd := m.endDrag() // nobody said that the last one was let go
	if msg.Button != tea.MouseLeft {
		return cmd
	}
	for _, e := range m.edges() {
		top := e.top
		if m.prefs.Compact {
			top--
		}
		if msg.X == e.x && msg.Y >= top && msg.Y < m.bottom() {
			m.held, m.at, m.touched = e.name, msg.X, m.opts.Now()
		}
	}
	return cmd
}

// drag notes where the pointer is. The line follows once for each frame, so of
// many motions only the newest counts.
func (m *Model) drag(msg tea.MouseMotionMsg) tea.Cmd {
	switch {
	case m.held == noEdge:
		m.same = true
		return nil
	case msg.Button == tea.MouseNone:
		return m.endDrag()
	}
	if m.at = msg.X; m.waits {
		m.same = true
		return nil
	}
	m.waits = true
	m.pull()
	return tea.Tick(dragFrame, func(time.Time) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			m.waits = false
			m.pull()
			return nil
		})
	})
}

// pull moves the held line to the pointer, as far as it goes.
func (m *Model) pull() {
	e, ok := m.edge(m.held)
	if !ok {
		return
	}
	want := m.at
	if e.name == rightEdge {
		want = m.w - 1 - m.at
	}
	if want = max(e.least, min(want, e.most)); want != e.now {
		*m.wide.of(e.name) = want
	}
}

func (m *Model) letGo(msg tea.MouseReleaseMsg) tea.Cmd {
	if m.held == noEdge {
		return nil
	}
	m.at = msg.X
	m.pull()
	return m.endDrag()
}

// endDrag lets go of the line and saves where it is now.
func (m *Model) endDrag() tea.Cmd {
	if m.held == noEdge {
		return nil
	}
	m.held, m.touched = noEdge, m.opts.Now()
	return m.keepSizes()
}

// checkDrag ends a drag whose line is gone, for example under a popup.
func (m *Model) checkDrag() tea.Cmd {
	if m.held == noEdge {
		return nil
	}
	if _, ok := m.edge(m.held); ok {
		return nil
	}
	return m.endDrag()
}

// resize has the keys for the widths. They count only where there is a line to
// move, and never while somebody types.
func (m *Model) resize(key string) (tea.Cmd, bool) {
	by := map[string]int{"<": -step, ">": step, "=": 0}
	d, ok := by[key]
	edges := m.edges()
	if !ok || len(edges) == 0 || m.typing() {
		return nil, false
	}
	if key == "=" {
		m.wide = widths{}
		return m.keepSoon(), true
	}
	for _, e := range edges {
		if n := max(e.least, min(e.now+d*e.keys, e.most)); e.keys != 0 && n != e.now {
			*m.wide.of(e.name) = n
			return m.keepSoon(), true
		}
	}
	if d < 0 {
		return m.say("This pane is as narrow as it gets."), true
	}
	return m.say("There is no room to make this pane wider."), true
}

// keepSoon saves once no key came for a moment.
func (m *Model) keepSoon() tea.Cmd {
	m.newest++
	mine := m.newest
	return tea.Tick(keepAfter, func(time.Time) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			if mine != m.newest || m.held != noEdge {
				return nil
			}
			return m.keepSizes()
		})
	})
}

// edges are the lines of the main screen. The middle gives and takes on its left
// first.
func (w *work) edges(m *Model) []edge {
	l := w.layout(m, m.w, m.h)
	if l.TooSmall || l.OnePane {
		return nil
	}
	left := edge{name: leftEdge, x: l.Left.W, top: l.Left.Y, now: l.Left.W, least: leastLeft, most: l.MostLeft}
	right := edge{name: rightEdge, x: l.Right.X - 1, top: l.Right.Y, now: l.Right.W, least: leastRight, most: l.MostRight}
	switch {
	case w.toRight:
		right.keys = 1
	case w.inCentre:
		left.keys, right.keys = -1, -1
	default:
		left.keys = 1
	}
	if l.Right.W == 0 {
		return []edge{left}
	}
	if right.x <= left.x { // the agent's pane lies over it
		return []edge{right}
	}
	return []edge{left, right}
}
