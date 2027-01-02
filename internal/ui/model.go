package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// Options say how to draw.
type Options struct {
	NoEmoji bool
	NoAnim  bool
	Open    string // a workspace to open at the start
	Now     func() time.Time
}

// screen fills the window. A popup lies on top of it.
type screen interface {
	key(m *Model, k tea.KeyPressMsg) tea.Cmd
	draw(m *Model, w, h int) []string
	typing() bool // a text field has the keys
}

type popup interface {
	key(m *Model, k tea.KeyPressMsg) tea.Cmd
	draw(m *Model, w int) []string // the inside
	width() int
	typing() bool
}

// Model is the whole program.
type Model struct {
	app    *app.App
	opts   Options
	look   look
	ctx    context.Context
	cancel context.CancelFunc

	w, h   int
	screen screen
	popups []popup
	work   *work // the open workspace
	first  *form // the first launch, while it is not finished

	prefs app.Preferences
	panes
	askedOld map[string]bool // servers whose old settings were asked about

	touched time.Time // the last key
	notice  notice
	spin    int
	few     bool // the terminal shows at most 16 colours, or none
	ticking bool
	busy    string                                          // something the screen waits for
	trying  *attempt                                        // which may ask for a password
	last    *attempt                                        // the newest one, also after it was left
	exec    func(tea.ExecCommand, tea.ExecCallback) tea.Cmd // hands over the terminal
	Err     error                                           // why the program ended, if something went wrong
}

type notice struct {
	text string
	bad  bool
	id   int
}

// New makes the model.
func New(a *app.App, opts Options) *Model {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	m := &Model{app: a, exec: tea.Exec, opts: opts, look: newLook(Themes[0]), w: 80, h: 24}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.touched = opts.Now()
	m.screen = &home{}
	return m
}

// then is a message that carries what to do next. Work happens in commands, and
// only its result changes the model.
type then func(*Model) tea.Cmd

// task runs f away from the screen. If the workspace it was for has closed by
// then, nobody wants the answer.
func task[T any](m *Model, f func(context.Context) (T, error), next func(*Model, T, error) tea.Cmd) tea.Cmd {
	ctx, w := m.ctx, m.work
	return func() tea.Msg {
		v, err := f(ctx)
		return then(func(m *Model) tea.Cmd {
			if w != nil && m.work != w {
				return nil
			}
			return next(m, v, err)
		})
	}
}

// do runs f, shows an error if there is one, and goes on otherwise.
func do(m *Model, f func(context.Context) error, next func(*Model) tea.Cmd) tea.Cmd {
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, f(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if next == nil {
			return nil
		}
		return next(m)
	})
}

const noticeTime = 6 * time.Second

func (m *Model) say(text string) tea.Cmd { return m.tell(text, false) }

func (m *Model) problem(err error) tea.Cmd { return m.tell(sentence(err.Error()), true) }

func (m *Model) tell(text string, bad bool) tea.Cmd {
	m.notice = notice{text, bad, m.notice.id + 1}
	id := m.notice.id
	return tea.Tick(noticeTime, func(time.Time) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			if m.notice.id == id {
				m.notice.text = ""
			}
			return nil
		})
	})
}

// sentence starts a message with a capital letter, but not the name of a program.
func sentence(s string) string {
	if program, _, _ := strings.Cut(s, " "); s == "" || slices.Contains([]string{"nmap", "ssh", "sudo"}, strings.TrimSuffix(program, ":")) {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (m *Model) push(p popup) { m.popups = append(m.popups, p) }

func (m *Model) pop() {
	if len(m.popups) > 0 {
		m.popups = m.popups[:len(m.popups)-1]
	}
}

func (m *Model) top() popup {
	if len(m.popups) == 0 {
		return nil
	}
	return m.popups[len(m.popups)-1]
}

func (m *Model) typing() bool {
	if p := m.top(); p != nil {
		return p.typing()
	}
	return m.screen.typing()
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd {
	theme := task(m, func(context.Context) (string, error) { return m.app.Theme(), nil }, func(m *Model, name string, _ error) tea.Cmd {
		m.setTheme(name)
		return nil
	})
	theme = tea.Batch(theme, m.loadPrefs(nothing))
	if m.opts.Open != "" {
		return tea.Batch(theme, m.open(m.opts.Open))
	}
	return tea.Batch(theme, m.begin())
}

func (m *Model) setTheme(name string) {
	if i := slices.IndexFunc(Themes, func(t Theme) bool { return t.Name == name }); i >= 0 {
		m.look = newLook(Themes[i])
	}
}

type tick struct{}

const frame = 125 * time.Millisecond

// animate keeps the working mark moving, only while something runs.
func (m *Model) animate() tea.Cmd {
	_, counts := m.screen.(*vpnScreen) // it shows how long the VPN is up
	if m.ticking || m.busy == "" && !counts && (m.work == nil || !m.work.working()) {
		return nil
	}
	m.ticking = true
	every := frame
	if m.still() {
		every = time.Second // the time still counts
	}
	return tea.Tick(every, func(time.Time) tea.Msg { return tick{} })
}

// Update implements tea.Model. It never reads a file or waits for anything.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.same = false
	cmd := m.update(msg)
	if !m.same {
		m.shown = nil
	}
	return m, tea.Batch(cmd, m.checkDrag(), m.animate(), m.readMarkdown())
}

func (m *Model) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m.endDrag()
	case tea.MouseClickMsg:
		return m.grab(msg)
	case tea.MouseMotionMsg:
		return m.drag(msg)
	case tea.MouseReleaseMsg:
		return m.letGo(msg)
	case tea.ColorProfileMsg:
		m.few = fewColours(msg)
	case then:
		return msg(m)
	case tick:
		m.ticking = false
		if !m.still() {
			m.spin++
		}
	case tea.PasteMsg:
		if p, ok := m.pasteTarget().(interface {
			paste(*Model, string) tea.Cmd
		}); ok && m.typing() {
			return p.paste(m, msg.Content)
		}
	case tea.MouseWheelMsg:
		k := tea.KeyPressMsg{Code: tea.KeyDown}
		if msg.Button == tea.MouseWheelUp {
			k.Code = tea.KeyUp
		} else if msg.Button != tea.MouseWheelDown {
			return nil
		}
		if p, ok := m.top().(interface {
			wheel(m *Model, y int, up bool) tea.Cmd
		}); ok && m.busy == "" {
			return p.wheel(m, msg.Y, k.Code == tea.KeyUp)
		}
		if s, ok := m.screen.(interface{ point(m *Model, x int) }); ok && m.top() == nil {
			s.point(m, msg.X)
		}
		return tea.Batch(m.endDrag(), m.key(k))
	case tea.KeyPressMsg:
		return tea.Batch(m.endDrag(), m.key(msg))
	}
	return nil
}

func (m *Model) pasteTarget() any {
	if p := m.top(); p != nil {
		return p
	}
	return m.screen
}

func (m *Model) key(k tea.KeyPressMsg) tea.Cmd {
	defer func() { m.touched = m.opts.Now() }()
	if k.String() == "ctrl+c" {
		return m.askQuit()
	}
	if m.busy != "" {
		if m.trying != nil && k.String() == "esc" {
			m.trying.stop(m)
		}
		return nil
	}
	if p := m.top(); p != nil {
		return p.key(m, k)
	}
	switch {
	case k.String() == "ctrl+k":
		return m.openSearch()
	case k.String() == "?" && !m.typing():
		return m.explain()
	}
	if cmd, used := m.resize(k.String()); used {
		return cmd
	}
	return m.screen.key(m, k)
}

// move turns a key into a step in a list.
func move(k tea.KeyPressMsg, at, count int) (int, bool) {
	switch k.String() {
	case "up", "k":
		at--
	case "down", "j":
		at++
	case "pgup":
		at -= 10
	case "pgdown":
		at += 10
	case "home":
		at = 0
	case "end":
		at = count - 1
	default:
		return at, false
	}
	return max(0, min(at, count-1)), true
}

// askQuit leaves at once if nothing runs, and says what would stop otherwise.
func (m *Model) askQuit() tea.Cmd {
	if q, ok := m.top().(*question); ok && q.quit {
		return m.quit()
	}
	if m.work == nil || !m.work.busy() {
		return m.quit()
	}
	q := m.leaving("quit")
	q.quit, q.then = true, (*Model).quit
	return m.ask(q)
}

// busy reports whether anything stops when the workspace closes.
func (w *work) busy() bool { return w.agent.Busy || w.ws.Busy() > 0 }

// leaving asks before work is left behind, and says what becomes of it.
func (m *Model) leaving(does string) question {
	w := m.work
	busy := w.ws.Busy()
	q := question{title: plural(busy, "action is", "actions are") + " still working. Stop and " + does + "?",
		help: "What arrived so far is kept and marked incomplete.", yes: "Stop and " + does, no: "Keep working"}
	host := w.ws.Host()
	if w.agent.Busy {
		q.help += " The agent stops too, and its goal waits for you."
		if busy == 0 {
			q.title, q.help = "The agent is still working. Stop and "+does+"?", "Its goal waits, and you can go on later."
			return q
		}
	}
	if !host.Remote {
		return q
	}
	left, most, forever := w.ws.Leaving()
	q.title, q.yes, q.no = plural(left, "action goes", "actions go")+" on without Rogue, on "+host.Name+". "+sentence(does)+" now?", sentence(does), "Stay here"
	if left == 0 {
		q.title = plural(busy, "action has", "actions have") + " not started. " + sentence(does) + " now?"
		q.help = "They do not start by themselves later."
		return q
	}
	q.help = "Rogue collects the results the next time you open this workspace."
	if !forever {
		q.help = "After " + long(most) + " without Rogue, what still runs is stopped. Open this workspace again before that to keep it going, or later to collect what was found."
		for _, j := range w.jobs(isRunning) {
			if j.Limit-m.opts.Now().Sub(j.Started) > most {
				q.help = "This may need longer than the " + long(most) + " it goes on without Rogue, and would then be cut off. Open this workspace again before that to keep it going."
			}
		}
	}
	if busy > left {
		q.help += " What has not started yet does not run."
	}
	q.help += " To stop everything from another computer: " + host.Stop
	return q
}

func (m *Model) quit() tea.Cmd {
	m.abandon()
	if s, ok := m.screen.(*hostSetup); ok {
		m.screen = &home{}
		return do(m, func(context.Context) error { _ = s.set.Close(); return nil }, (*Model).quit)
	}
	return m.leave("Closing…", func(m *Model) tea.Cmd {
		return m.leftBehind(func(m *Model) tea.Cmd {
			m.cancel()
			return m.quitSaved()
		})
	})
}

// leave closes the workspace, which stops everything that runs.
func (m *Model) leave(why string, next func(*Model) tea.Cmd) tea.Cmd {
	if m.work == nil {
		return next(m)
	}
	m.abandon()
	m.busy, m.popups = why, nil
	ws, keep := m.work.ws, m.work.report.last(m.work.ws)
	m.work.stop()
	return task(m, func(context.Context) (struct{}, error) { return struct{}{}, errors.Join(keep(), ws.Close()) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		m.busy, m.work, m.screen = "", nil, &home{}
		if err != nil {
			m.Err = err
		}
		return next(m)
	})
}

// open leaves whatever is open and opens a workspace.
func (m *Model) open(name string) tea.Cmd { return m.opening(name, true, nothing) }

// openNew opens a workspace that was only just made. Its VPN waits for a yes.
func (m *Model) openNew(name string, next func(*Model) tea.Cmd) tea.Cmd {
	return m.opening(name, false, next)
}

func (m *Model) opening(name string, connect bool, next func(*Model) tea.Cmd) tea.Cmd {
	return m.leave("Closing…", func(m *Model) tea.Cmd {
		m.busy = "Opening " + lastPart(name) + "…"
		type opened struct {
			ws   *app.Workspace
			snap *app.Snapshot
			vpn  bool // it connects by itself
		}
		return task(m, func(ctx context.Context) (opened, error) {
			ws, err := m.app.Open(ctx, name)
			if err != nil {
				if ws != nil {
					err = errors.Join(err, ws.Close())
				}
				return opened{}, err
			}
			snap, err := ws.Load(ctx)
			if err != nil {
				return opened{}, errors.Join(err, ws.Close())
			}
			return opened{ws, snap, connect && ws.ConnectsVPN(ctx)}, nil
		}, func(m *Model, o opened, err error) tea.Cmd {
			m.busy = ""
			if err != nil {
				return tea.Batch(m.goHome(), m.problem(err))
			}
			m.work = newWork(m, o.ws, o.snap)
			m.screen = m.work
			cmds := []tea.Cmd{m.work.begin(m), m.work.back(m)}
			if o.vpn {
				cmds = append(cmds, m.connectVPN(nil))
			}
			return tea.Batch(append(cmds, m.leftBehind(nothing), next(m))...)
		})
	})
}

// nothing is for what has no next step.
func nothing(*Model) tea.Cmd { return nil }

func lastPart(s string) string {
	s = strings.TrimRight(s, "/")
	return s[strings.LastIndexByte(s, '/')+1:]
}

// View implements tea.Model.
func (m *Model) View() tea.View {
	if m.shown == nil {
		v := m.view()
		m.shown = &v
	}
	return *m.shown
}

func (m *Model) view() tea.View {
	v := tea.NewView(m.draw())
	v.AltScreen = true
	if !m.prefs.NoMouse {
		v.MouseMode = tea.MouseModeCellMotion
	}
	v.BackgroundColor = lipgloss.Color(background)
	v.WindowTitle = "Rogue"
	v.ProgramStatus = &tea.ProgramStatus{State: tea.ProgramStateIdle, App: "rogue"}
	switch {
	case m.trying != nil && m.trying.box != nil:
		v.ProgramStatus.State = tea.ProgramStateBlocked
	case m.work == nil:
	case m.work.needsYou():
		v.ProgramStatus.State = tea.ProgramStateBlocked
	case m.work.working():
		v.ProgramStatus.State = tea.ProgramStateWorking
	}
	return v
}

func (m *Model) draw() string {
	if layOut(m.w, m.h, false).TooSmall {
		rows := wrap("Rogue needs a window of at least 60 by 20. This one is "+itoa(m.w)+" by "+itoa(m.h)+".", max(1, m.w), m.look.plain)
		return strings.Join(block(rows, max(1, m.w), max(1, m.h)), "\n")
	}
	m.look = m.look.on(m.bare(), m.few)
	rows, last := m.fit(), m.bottom()
	if m.busy != "" {
		rows[last] = paint(m.w, nil, span{"  " + m.spinner() + " ", m.look.info}, span{m.busy, m.look.bold}, span{m.stops(), m.look.dim})
	} else if m.notice.text != "" {
		st, mark := m.look.good, "  ✓ "
		if m.notice.bad {
			st, mark = m.look.attention, "  ! "
		}
		lines := wrap(m.notice.text, m.w-6, m.look.plain)
		if len(lines) > 4 {
			lines = append(lines[:3], m.look.dim.Render("…"))
		}
		for i, l := range lines { // the last line covers the rule, not the content
			if i > 0 {
				mark = "    "
			}
			rows[last+1-len(lines)+i] = block([]string{st.Render(mark) + l}, m.w, 1)[0]
		}
	}
	out := strings.Join(rows, "\n")
	for _, p := range m.popups {
		w := min(p.width(), m.w-2)
		out = m.look.popup(out, m.w, m.h, w, p.draw(m, w-6))
	}
	return out
}

var spinner = []string{"◐", "◓", "◑", "◒"}

// bareSpinner is for terminals that cannot draw the other one.
var bareSpinner = []string{"|", "/", "-", "\\"}

func (m *Model) spinner() string {
	if m.bare() {
		return bareSpinner[m.spin%len(bareSpinner)]
	}
	return spinner[m.spin%len(spinner)]
}

// top line of every screen of a workspace.
func (m *Model) head(w int, left, right []span, tabs ...tab) []string {
	return m.look.header(w, !m.bare(), left, right, tabs...)
}
