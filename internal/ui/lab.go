package ui

import (
	"context"
	"io"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// The stages of labScreen.
const (
	labLooking = iota
	labShown
	labWorking
	labFailed
)

// labScreen starts, stops and removes the practice lab. Nothing is downloaded or
// started without a yes.
type labScreen struct {
	from   screen
	set    *app.Lab
	stage  int
	doing  string
	err    string
	stop   context.CancelFunc // gives up what goes on
	gaveUp bool
}

func (m *Model) openLab() tea.Cmd {
	s := &labScreen{from: m.screen}
	m.screen = s
	return task(m, func(context.Context) (*app.Lab, error) { return m.app.OpenLab() }, func(m *Model, set *app.Lab, err error) tea.Cmd {
		if err != nil {
			m.screen = s.from
			return m.problem(err)
		}
		if s.set = set; m.screen != screen(s) {
			return do(m, func(context.Context) error { return set.Close() }, nil)
		}
		return s.look(m, false)
	})
}

func (s *labScreen) typing() bool { return false }

func (s *labScreen) where() string {
	if s.set == nil || s.set.Now.Where == "" {
		return "this computer"
	}
	return s.set.Now.Where
}

// look finds out how things are, with the terminal free for a password if asked.
func (s *labScreen) look(m *Model, free bool) tea.Cmd {
	s.stage = labLooking
	after := func(m *Model, err error) tea.Cmd {
		if err != nil && !free && app.NeedsPassword(err) && m.screen == screen(s) {
			return s.look(m, true)
		}
		return s.after(err)
	}
	if !free {
		return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, s.set.Look(ctx, false) }, func(m *Model, _ struct{}, err error) tea.Cmd { return after(m, err) })
	}
	return m.exec(&handover{say: func(w io.Writer) {
		_, _ = w.Write([]byte("\nConnecting to " + app.Escape(s.where()) + ". If SSH needs a password, it asks you itself. Rogue never sees it.\n"))
	}, run: func() error { return s.set.Look(m.ctx, true) }}, func(err error) tea.Msg {
		return then(func(m *Model) tea.Cmd { return after(m, err) })
	})
}

func (s *labScreen) after(err error) tea.Cmd {
	if s.stage = labShown; err != nil {
		s.stage, s.err = labFailed, sentence(err.Error())
	}
	return nil
}

// work does something that takes a while. Esc gives up.
func (s *labScreen) work(m *Model, doing string, f func(context.Context) error) tea.Cmd {
	s.stage, s.doing, s.gaveUp = labWorking, doing, false
	ctx, cancel := context.WithCancel(m.ctx)
	s.stop = cancel
	return task(m, func(context.Context) (struct{}, error) { defer cancel(); return struct{}{}, f(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if s.stop = nil; s.gaveUp && err != nil {
			return s.look(m, false)
		}
		return s.after(err)
	})
}

func (s *labScreen) start(m *Model) tea.Cmd {
	doing := "Starting the practice lab…"
	if !s.set.Now.Image {
		doing = "Downloading and starting the practice lab…"
	}
	return s.work(m, doing, s.set.Start)
}

// leave goes back, or on to somewhere else. The lab stays as it is.
func (s *labScreen) leave(m *Model, next func(*Model) tea.Cmd) tea.Cmd {
	m.screen = s.from
	set := s.set
	if set == nil {
		return nil
	}
	cmds := []tea.Cmd{func() tea.Msg { _ = set.Close(); return nil }}
	if next != nil {
		return tea.Batch(append(cmds, next(m))...)
	}
	if x, ok := s.from.(interface{ load(*Model) tea.Cmd }); ok {
		cmds = append(cmds, x.load(m))
	}
	return tea.Batch(cmds...)
}

func (s *labScreen) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if s.stage == labWorking {
		if key == "esc" && s.stop != nil {
			s.gaveUp = true
			s.stop()
			s.doing = "Stopping…"
		}
		return nil
	}
	if key == "esc" {
		return s.leave(m, nil)
	}
	if s.stage == labFailed && (key == "enter" || key == "t") {
		return s.look(m, false)
	}
	if s.stage != labShown {
		return nil
	}
	now := s.set.Now
	switch {
	case key == "t":
		return s.look(m, false)
	case !now.Ready:
		if key == "enter" {
			return s.look(m, false)
		}
	case key == "enter" && now.Running && now.Folder != "":
		return s.enter(m)
	case key == "enter":
		return s.start(m)
	case key == "s" && now.Running:
		return s.work(m, "Stopping the practice lab…", s.set.Stop)
	case key == "x" && now.There:
		return m.ask(question{title: "Remove the practice lab?", help: "Its workspace stays, with everything you found. You can set the lab up again at any time.", yes: "Remove", no: "Keep",
			then: func(m *Model) tea.Cmd { return s.work(m, "Removing the practice lab…", s.set.Remove) }})
	}
	return nil
}

// enter opens the workspace of the lab.
func (s *labScreen) enter(m *Model) tea.Cmd {
	folder := s.set.Now.Folder
	open := func(m *Model) tea.Cmd { return m.open(folder) }
	if m.first != nil {
		return s.leave(m, func(m *Model) tea.Cmd { return m.endSetup(open) })
	}
	if w := m.work; w != nil {
		if w.ws.Folder() == folder {
			return s.leave(m, func(m *Model) tea.Cmd { m.screen = w; return nil })
		}
		if w.busy() {
			q := m.leaving("close")
			q.then = func(m *Model) tea.Cmd { return s.leave(m, open) }
			return m.ask(q)
		}
	}
	return s.leave(m, open)
}

func (s *labScreen) draw(m *Model, w, h int) []string {
	l := m.look
	rows := m.head(w, nil, nil)
	bw := min(76, w-4)
	var body []string
	left, right := []hint{}, []hint{{"?", "explain"}, {"esc", "back"}}
	switch s.stage {
	case labLooking:
		body = append(wrap("Looking for Docker on "+s.where(), bw, l.bold), wrap("This changes nothing.", bw, l.dim)...)
	case labWorking:
		body = append(wrap(s.doing, bw, l.bold), wrap("This can take a few minutes the first time.", bw, l.dim)...)
		right[1].does = "give up"
	case labFailed:
		body = append(wrap("That did not work", bw, l.bold), wrap(s.err, bw, l.danger)...)
		left = []hint{{"enter", "look again"}}
	default:
		body, left = s.shown(l, bw)
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, right)...)
}

func (s *labScreen) shown(l look, w int) (out []string, left []hint) {
	now := s.set.Now
	add := func(rows ...string) { out = append(out, rows...) }
	fact := func(name, value string) { add(l.fact(w, name, span{value, l.plain})) }
	reach := "only this computer"
	if now.Private {
		reach = "only programs on " + s.where()
	}
	switch {
	case !now.Ready:
		add(wrap("The practice lab needs Docker", w, l.bold)...)
		add(wrap(now.Problem, w, l.attention)...)
		if now.Fix != "" {
			add("")
			add(wrap(now.Fix, w, l.plain)...)
		}
		if now.Command != "" {
			add(wrapCommand(now.Command, w, l.bold)...)
		}
		return out, []hint{{"enter", "look again"}}
	case now.Running && now.Folder != "":
		add(wrap("The practice lab is running", w, l.bold)...)
		add(wrap("Everything in it may be tested. Open its workspace to begin.", w, l.dim)...)
		add("")
		fact("Address", now.Address+", port "+app.LabPort)
		fact("Runs on", s.where())
		fact("Reachable by", reach)
		stop, remove := s.set.ByHand()
		add("", l.dim.Render("To stop or remove it without Rogue:"))
		add(wrapCommand(stop, w, l.plain)...)
		add(wrapCommand(remove, w, l.plain)...)
		return out, []hint{{"enter", "open its workspace"}, {"s", "stop"}, {"x", "remove"}}
	case now.Running:
		add(wrap("The practice lab runs, but it is not finished", w, l.bold)...)
		add(wrap("Rogue still has to see it answer, and to make a workspace for it.", w, l.dim)...)
		return out, []hint{{"enter", "finish"}, {"s", "stop"}, {"x", "remove"}}
	case now.There:
		add(wrap("The practice lab is not running", w, l.bold)...)
		if now.Problem != "" {
			add(wrap(now.Problem+" Rogue sets it up again before it starts.", w, l.attention)...)
		} else {
			add(wrap("It is set up on "+s.where()+", and starts in a few seconds.", w, l.dim)...)
		}
		return out, []hint{{"enter", "start it"}, {"x", "remove"}}
	}
	add(wrap("Start the practice lab?", w, l.bold)...)
	add(wrap("It is OWASP Juice Shop, a web shop that is full of holes on purpose. Rogue starts it with Docker and makes a workspace for it, so you can try everything there.", w, l.dim)...)
	add("")
	if now.Problem != "" {
		add(wrap(now.Problem, w, l.attention)...)
		add("")
	}
	fact("Runs on", s.where())
	download := "about 115 MB, from Docker Hub"
	if now.Image {
		download = "none, it is here already"
	}
	fact("Download", download)
	fact("Reachable by", reach)
	return out, []hint{{"enter", "yes, start it"}}
}

func (s *labScreen) explain(*Model) explanation {
	return explanation{title: "Practice lab", kind: "Learn", text: "A small web shop with many known holes, made for learning. It runs in Docker, on the computer that runs your tools.",
		matters: "It must never be open to a network, so Rogue checks that each time", next: "Start it, open its workspace, and choose a lesson."}
}
