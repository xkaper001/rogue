package ui

import (
	"cmp"
	"context"
	"errors"
	"io"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

var hostSteps = []string{"Tools host", "User", "Check"}

// addHost asks for a machine and a user. It contacts nobody.
func (m *Model) addHost() tea.Cmd {
	type known struct {
		names []string
		draft app.HostDraft
	}
	return task(m, func(context.Context) (known, error) {
		names, err1 := m.app.NewHosts()
		d, err2 := m.app.LoadHostDraft()
		return known{names, d}, errors.Join(err1, err2)
	}, func(m *Model, k known, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		d, back := k.draft, m.screen
		f := &form{steps: hostSteps, at: d.Step, typed: map[string]string{}, saved: d.Step != ""}
		f.save = func(step string) func(context.Context) error {
			c := d
			c.Step = step
			return func(context.Context) error { return m.app.SaveHostDraft(c) }
		}
		f.leave = func(m *Model) tea.Cmd {
			if m.first != nil && back == screen(m.first) {
				return m.backToSetup("host")
			}
			m.screen = back
			return nil
		}
		f.pages = func() []page {
			return hostPages(k.names, &d, func(name string) string { return m.app.HostUser(m.ctx, name) })
		}
		f.done = func(m *Model) tea.Cmd { return m.setUpHost(d.Name, d.User) }
		if d.Step == "" {
			d.Step = "host"
			if len(k.names) == 0 {
				d.Step = "address"
			}
		}
		f.show(m, d.Step)
		m.screen = f
		return nil
	})
}

func hostPages(names []string, d *app.HostDraft, user func(string) string) []page {
	choices := make([]option, 0, len(names)+1)
	for _, n := range names {
		choices = append(choices, option{value: n, label: n, help: "From your SSH settings"})
	}
	choices = append(choices, option{value: "", label: "Another machine", help: "Type its address"})
	first := []page{{id: "host", step: "Tools host", title: "Where do your tools run?", help: "Any Linux machine you can reach over SSH.", choices: choices,
		chosen: func() string { return cmp.Or(d.Name, choices[0].value) }, pick: func(s string) string {
			if s == "" {
				return "address"
			}
			if s != d.Name {
				d.Name, d.User = s, user(s)
			}
			return "user"
		}}}
	if len(names) == 0 {
		first = nil
	}
	return append(first,
		page{id: "address", step: "Tools host", hidden: len(names) > 0, next: "user", title: "What is its address?", help: "An address or a name that ssh understands. Only this computer uses it.",
			placeholder: "203.0.113.24", get: func() string { return d.Name }, set: func(s string) error {
				if err := app.CheckHost(s, ""); err != nil {
					return err
				}
				if s != d.Name {
					d.Name, d.User = s, user(s)
				}
				return nil
			}},
		page{id: "user", step: "User", next: "done", title: "Who should Rogue sign in as?", help: "The user name on " + d.Name + ".", placeholder: "kali",
			tip: "If it needs a password, SSH asks you directly. Rogue never sees it.", get: func() string { return d.User }, set: func(s string) error {
				if err := app.CheckHost(d.Name, s); err != nil {
					return err
				}
				d.User = s
				return nil
			}})
}

// The stages of hostSetup.
const (
	readingKey = iota
	askKey
	signingIn
	showReport
	hostFailed
)

// hostSetup checks a machine and gets it ready. It changes nothing there without
// a yes.
type hostSetup struct {
	name, user string
	set        *app.HostSetup
	stage      int
	failed     int // the stage to try again
	err        string
	saved      bool
}

func (m *Model) setUpHost(name, user string) tea.Cmd {
	s := &hostSetup{name: name, user: user}
	set, err := m.app.SetUpHost(name, user)
	if err != nil {
		return m.problem(err)
	}
	s.set, m.screen = set, s
	return s.readKey(m, false)
}

func (s *hostSetup) typing() bool { return false }

// leave goes back to the list.
func (s *hostSetup) leave(m *Model, next func(*Model) tea.Cmd) tea.Cmd {
	set := s.set
	return do(m, func(context.Context) error { return set.Close() }, func(m *Model) tea.Cmd {
		if m.first != nil {
			if !s.saved {
				return m.backToSetup("host")
			}
			m.screen = m.first
			return do(m, func(context.Context) error { return m.app.DefaultHost(s.name) }, func(m *Model) tea.Cmd { return m.setupGoesOn("ai") })
		}
		var home screen = &home{}
		if m.work != nil {
			home = m.work
		}
		m.screen = home
		cmd := m.openSettings(hostsPage)
		if h, ok := home.(interface{ load(*Model) tea.Cmd }); ok {
			cmd = tea.Batch(cmd, h.load(m))
		}
		if next != nil {
			cmd = tea.Batch(cmd, next(m))
		}
		return cmd
	})
}

// step runs a part of the setup, with the terminal free for a password if asked.
func (s *hostSetup) step(m *Model, stage int, free bool, f func(ctx context.Context, free bool) error, next func(*Model) tea.Cmd) tea.Cmd {
	s.stage = stage
	after := func(m *Model, err error) tea.Cmd {
		m.busy = ""
		if m.screen != screen(s) {
			return nil
		}
		if err != nil && !free && app.NeedsPassword(err) {
			return s.step(m, stage, true, f, next)
		}
		if err != nil {
			s.stage, s.failed, s.err = hostFailed, stage, sentence(err.Error())
			return nil
		}
		return next(m)
	}
	if !free {
		m.busy = "Asking " + s.name + "…"
		return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, f(ctx, false) }, func(m *Model, _ struct{}, err error) tea.Cmd { return after(m, err) })
	}
	return m.exec(&handover{say: func(w io.Writer) {
		_, _ = w.Write([]byte("\nConnecting to " + app.Escape(s.name) + ". If SSH or sudo needs a password, it asks you itself. Rogue never sees it.\n"))
	}, run: func() error { return f(m.ctx, true) }}, func(err error) tea.Msg {
		return then(func(m *Model) tea.Cmd { return after(m, err) })
	})
}

func (s *hostSetup) readKey(m *Model, free bool) tea.Cmd {
	return s.step(m, readingKey, free, s.set.ReadKey, func(m *Model) tea.Cmd {
		s.stage = askKey
		return nil
	})
}

func (s *hostSetup) signIn(m *Model, free bool) tea.Cmd {
	return s.step(m, signingIn, free, s.set.SignIn, func(*Model) tea.Cmd { s.stage = showReport; return nil })
}

func (s *hostSetup) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "esc" {
		return s.leave(m, nil)
	}
	switch s.stage {
	case askKey:
		confirm := func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return s.set.Confirm() }, func(m *Model) tea.Cmd { return s.signIn(m, false) })
		}
		switch {
		case s.set.Key.Changed && key == "enter": // Cancel is the default
			return s.leave(m, nil)
		case s.set.Key.Changed && key == "c":
			return m.ask(question{title: "Trust the new key of " + s.name + "?", help: "Only if you know why it changed, for example because the machine was set up again. Otherwise somebody may be pretending to be it.",
				yes: "Trust it", no: "Cancel", then: confirm})
		case key == "enter":
			return confirm(m)
		}
	case hostFailed:
		switch key {
		case "enter", "t":
			return s.again(m, false)
		case "p":
			return s.again(m, true)
		}
	case showReport:
		now := s.set.Now
		save := func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return errors.Join(s.set.Save(), m.app.SaveHostDraft(app.HostDraft{})) }, func(m *Model) tea.Cmd {
				s.saved = true
				return s.leave(m, func(m *Model) tea.Cmd { return m.say(s.name + " is ready.") })
			})
		}
		switch {
		case key == "t":
			return s.signIn(m, false)
		case now.Problem != "":
		case key == "enter" && (now.Install || now.Must), key == "u" && now.Update:
			return s.step(m, showReport, true, func(ctx context.Context, _ bool) error { return s.set.Install(ctx) }, func(m *Model) tea.Cmd { return m.say("The runner is in place.") })
		case key == "enter":
			return save(m)
		}
	}
	return nil
}

func (s *hostSetup) again(m *Model, free bool) tea.Cmd {
	switch s.failed {
	case readingKey:
		return s.readKey(m, free)
	case signingIn:
		return s.signIn(m, free)
	}
	return s.signIn(m, false) // the install failed: look at what is there now
}

func (s *hostSetup) draw(m *Model, w, h int) []string {
	l := m.look
	f := &form{steps: hostSteps}
	rows := m.head(w, nil, f.stepLine(l, page{step: "Check"}, w))
	bw := min(76, w-4)
	var body []string
	add := func(rows ...string) { body = append(body, rows...) }
	left, right := []hint{}, []hint{{"?", "explain"}, {"esc", "back"}}
	switch s.stage {
	case askKey:
		k := s.set.Key
		if k.Changed {
			add(wrap("The key of "+s.name+" has changed", bw, l.danger)...)
			add(wrap("Somebody may be pretending to be this machine, or it was set up again. Nothing was sent.", bw, l.plain)...)
			left = []hint{{"enter", "cancel"}, {"c", "I know why it changed"}}
		} else {
			add(wrap("Is this the machine you meant?", bw, l.bold)...)
			add(wrap("Every machine has its own key. Rogue never signs in where it is another one.", bw, l.dim)...)
			left = []hint{{"enter", "yes, this is it"}}
		}
		add("", l.fact(bw, "Machine", span{s.name, l.plain}), l.fact(bw, "Key", span{k.Kind, l.plain}))
		add(wrapCommand(k.Fingerprint, bw, l.bold)...)
		add("")
		switch {
		case k.Changed:
		case k.Known:
			add(l.good.Render("✓ ") + l.dim.Render("You have confirmed this key before."))
		default:
			add(wrap("You have not seen this key before. Compare it with what your cloud provider shows, or on the machine itself with:", bw, l.dim)...)
			add(wrapCommand("ssh-keygen -lf /etc/ssh/ssh_host_"+strings.ToLower(k.Kind)+"_key.pub", bw, l.plain)...)
		}
	case hostFailed:
		add(wrap("That did not work", bw, l.bold)...)
		add(wrap(s.err, bw, l.danger)...)
		left = []hint{{"enter", "try again"}, {"p", "try again, and let SSH ask me"}}
	case showReport:
		body, left = s.report(l, bw)
	default:
		add(wrap("Looking at "+s.name, bw, l.bold)...)
		add(wrap("This changes nothing there.", bw, l.dim)...)
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, right)...)
}

func (s *hostSetup) report(l look, w int) (out []string, left []hint) {
	now := s.set.Now
	add := func(rows ...string) { out = append(out, rows...) }
	again := hint{"t", "test again"}
	switch {
	case now.Problem != "":
		add(wrap(s.name+" cannot run your tools", w, l.bold)...)
		add(wrap(now.Problem, w, l.danger)...)
		left = []hint{again}
	case now.Install:
		add(wrap("Put Rogue’s runner on "+s.name+"?", w, l.bold)...)
		add(wrap("It starts your tools behind a firewall that keeps them inside your scope. Rogue copies one file to /opt/rogue, where only root can change it. It never listens on the network, and runs only while you work.", w, l.dim)...)
		left = []hint{{"enter", "yes, install it"}, again}
	case now.Must:
		add(wrap("Update Rogue’s runner on "+s.name+"?", w, l.bold)...)
		add(wrap("The one that is there belongs to another version of Rogue, and does not understand this one.", w, l.dim)...)
		left = []hint{{"enter", "yes, update it"}, again}
	default:
		add(wrap(s.name+" is ready", w, l.bold)...)
		if now.Update {
			add(wrap("Its runner works, but it is not the one that came with this Rogue.", w, l.dim)...)
		}
		left = []hint{{"enter", "yes, use it"}, again}
		if now.Update {
			left = append(left, hint{"u", "update the runner"})
		}
	}
	add("", l.fact(w, "Signed in as", span{now.User, l.plain}), l.fact(w, "System", span{now.System, l.plain}))
	tools := "none that Rogue knows"
	if n := len(now.Tools); n > 0 {
		tools = few(now.Tools)
	}
	add(l.fact(w, "Tools found", span{tools, l.plain}))
	if now.Problem == "" {
		add(l.fact(w, "Firewall", span{"starts with the first tool", l.plain}))
	}
	if now.Address != "" {
		add(l.fact(w, "Its address", span{now.Address, l.plain}))
	}
	add(diskLine(l, w, now.Encrypted)...)
	if now.NoPass {
		add(wrap("sudo needs no password there, so any program that user starts can take over that machine.", w, l.attention)...)
	}
	if now.Problem == "" {
		add("")
		add(wrap("Your commands and what they print pass through this machine. Check that its provider allows scanning. On client work, the client may need to agree.", w, l.dim)...)
	}
	return out, left
}

func (s *hostSetup) explain(*Model) explanation {
	if s.stage == askKey {
		return explanation{title: "Host key", kind: "question", text: "The first time you connect to a machine, its key proves who it is. Later, Rogue refuses any machine that shows another one.",
			matters: "Somebody between you and the machine could otherwise read your commands and results", next: "Compare the whole line with the one you got from the machine or its provider."}
	}
	return explanation{title: "Tools host", kind: "question", text: "Rogue signs in with your own SSH settings and keys. It never passes on your SSH agent, and never sees a password.",
		next: "Nothing is installed until you say yes."}
}
