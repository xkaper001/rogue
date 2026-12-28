package ui

import (
	"context"
	"errors"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// Steps of the first launch that have questions of their own. Their answers are
// in the draft of the tools host or the AI.
const (
	setupNewHost = "new host"
	setupNewAI   = "new ai"
)

// begin shows the first launch to somebody new, and Home to everybody else.
func (m *Model) begin() tea.Cmd {
	return task(m, func(context.Context) (string, error) { return m.app.Setup() }, func(m *Model, step string, err error) tea.Cmd {
		switch {
		case err != nil:
			return tea.Batch(m.goHome(), m.problem(err))
		case step == "":
			return m.toLast()
		case step == app.SetupNew:
			m.screen = &splash{}
			return nil
		}
		return m.setup(step)
	})
}

// toLast opens the last workspace if the operator wants that, and Home otherwise.
func (m *Model) toLast() tea.Cmd {
	return task(m, func(context.Context) (string, error) {
		if p, err := m.app.Preferences(); err != nil || !p.OpenLast {
			return "", err
		}
		return m.app.LastWorkspace()
	}, func(m *Model, folder string, err error) tea.Cmd {
		if err != nil {
			return tea.Batch(m.goHome(), m.problem(err))
		}
		if folder == "" {
			return m.goHome()
		}
		return m.open(folder)
	})
}

// splash welcomes somebody who opens Rogue for the first time.
type splash struct{}

func (*splash) typing() bool { return false }

func (*splash) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter":
		return do(m, func(context.Context) error { return m.app.SetSetup("mode") }, func(m *Model) tea.Cmd { return m.setup("mode") })
	case "esc":
		return m.endSetup((*Model).goHome)
	}
	return nil
}

func (*splash) draw(m *Model, w, h int) []string {
	l, bw := m.look, min(64, w-4)
	rows := append(l.brand(w >= 80 && h >= 30 && !m.bare()), "", "")
	rows = append(rows, l.bold.Render("A workspace for authorised security testing."), "")
	rows = append(rows, wrap("Learn by doing, work by hand, or hand the job to an agent. Your scope, evidence and findings stay together in one place.", bw, l.plain)...)
	rows = append(rows, "", l.dim.Render("Setup takes about a minute."), "", l.button.Render(" Enter ")+l.bold.Render(" Begin setup"))
	at := middle(w, h, bw, len(rows))
	return block(append(block(nil, w, at.Y), center(rows, w)...), w, h)
}

func (*splash) explain(*Model) explanation {
	return explanation{title: "Rogue", kind: "welcome", text: "Four short questions: how you want to work, where your tools run, which AI you use, and what you want to work on first. You can change every answer later.",
		next: "Press enter. Nothing is contacted unless you ask for it."}
}

// endSetup never shows the first launch again.
func (m *Model) endSetup(next func(*Model) tea.Cmd) tea.Cmd {
	m.first = nil
	return do(m, func(context.Context) error { return m.app.SetSetup(app.SetupDone) }, next)
}

// setup asks the questions of the first launch, starting at a step.
func (m *Model) setup(step string) tea.Cmd {
	inside := step
	switch step {
	case setupNewHost:
		step = "host"
	case setupNewAI:
		step = "ai"
	}
	type known struct {
		names []string
		mode  string
	}
	return task(m, func(context.Context) (known, error) {
		names, err := m.app.NewHosts()
		if step == "mode" {
			return known{names, app.Learn}, err
		}
		return known{names, m.app.StartMode()}, err
	}, func(m *Model, k known, err error) tea.Cmd {
		f := &form{steps: []string{"Mode", "Tools host", "AI", "First workspace"}, typed: map[string]string{}, saved: step != "mode"}
		picked := ""
		f.save = func(step string) func(context.Context) error {
			mode := k.mode
			return func(context.Context) error { return errors.Join(m.app.SetStartMode(mode), m.app.SetSetup(step)) }
		}
		f.leave = func(m *Model) tea.Cmd { m.screen, m.first = &splash{}, nil; return nil }
		f.pages = func() []page { return m.setupPages(k.names, &k.mode, &picked) }
		f.done = func(m *Model) tea.Cmd {
			switch f.at {
			case "host":
				return m.setupHost(picked)
			case "ai":
				return m.setupAI(f, picked == "local")
			}
			if picked == "lab" {
				return m.openLab()
			}
			if picked == "later" {
				return m.endSetup((*Model).goHome)
			}
			d := app.NewDraft()
			d.Step = "name"
			return do(m, func(context.Context) error { return m.app.SaveDraft(*d) }, func(m *Model) tea.Cmd {
				return m.endSetup(func(m *Model) tea.Cmd { return m.newWorkspace(d) })
			})
		}
		f.show(m, step)
		m.screen, m.first = f, f
		if err != nil {
			return m.problem(err)
		}
		switch inside {
		case setupNewHost:
			return m.addHost()
		case setupNewAI:
			return m.addAI()
		}
		return nil
	})
}

// firstModes says what each mode is like, in the order of the first launch.
var firstModes = []option{
	{value: app.Learn, label: "Teach me", right: "Learn", help: "A coach guides you through a real target, one question at a time."},
	{value: app.Direct, label: "I’ll drive", right: "Direct", help: "You choose and run every step. Ask for help when you want it."},
	{value: app.Assist, label: "Work with me", right: "Assist", help: "The agent plans and runs steps, and asks before touching a target."},
	{value: app.Autonomous, label: "Do it for me", right: "Autonomous", help: "The agent works on its own, inside limits you set first."},
}

func (m *Model) setupPages(names []string, mode, picked *string) []page {
	here := "Rogue checks each command here, but only Linux can block the rest"
	if on, _ := m.app.Options.Gateway(); on {
		here = "Your tools run behind Rogue’s firewall"
	}
	hosts := []option{{value: "here", label: "This computer", help: here}}
	for _, n := range names {
		hosts = append(hosts, option{value: "ssh " + n, label: n, help: "From your SSH settings"})
	}
	hosts = append(hosts, option{value: "ssh ", label: "Another machine", help: "Type its address"})
	start := func(s string) string { *picked = s; return "done" }
	return []page{
		{id: "mode", step: "Mode", title: "How do you want to start?", help: "You can switch at any time. Your work stays where it is.", tip: "Only test systems you own or have written permission to test.",
			choices: firstModes, chosen: func() string { return *mode }, able: func(s string) error {
				if on, _ := m.app.Options.Gateway(); s == app.Autonomous && !on {
					return errNotAlone
				}
				return nil
			}, pick: func(s string) string { *mode = s; return "" }},
		{id: "host", step: "Tools host", title: "Where do your tools run?", help: "Any Linux machine you can reach over SSH, or this computer.", choices: hosts,
			chosen: func() string { return "here" }, pick: func(s string) string {
				if s == "here" {
					return ""
				}
				return start(s)
			}},
		{id: "ai", step: "AI", title: "Which AI should Rogue use?", help: "It answers questions, coaches and plans. You can change it at any time.", tip: "Without one, lessons and everything you run yourself still work. Assist and Autonomous need one before the agent can start.",
			choices: []option{{value: "online", label: "An online service", help: "You’ll need an account and a key from them"}, {value: "local", label: "An AI on this computer", help: "Private, but needs a fairly powerful machine"},
				{value: "skip", label: "None for now", help: "You can add one later in Settings"}},
			chosen: func() string { return "online" }, pick: func(s string) string {
				if s == "skip" {
					return ""
				}
				return start(s)
			}},
		{id: "workspace", step: "First workspace", title: "What do you want to work on first?", help: "A workspace holds one job: what you may test, what you found, and the proof.",
			choices: []option{{value: "own", label: "Something I may test", help: "A few short questions. Nothing is contacted yet"},
				{value: "lab", label: "The practice lab", help: "A safe app to practise on, on your own machine. Needs Docker"},
				{value: "later", label: "I’ll decide later", help: "Rogue opens the list of your workspaces"}},
			chosen: func() string { return "own" }, pick: start},
	}
}

// setupHost adds a tools host, then comes back.
func (m *Model) setupHost(picked string) tea.Cmd {
	name := picked[len("ssh "):]
	return do(m, func(ctx context.Context) error {
		d := app.HostDraft{Step: "address"}
		if name != "" {
			d = app.HostDraft{Name: name, User: m.app.HostUser(ctx, name), Step: "user"}
		}
		return errors.Join(m.app.SaveHostDraft(d), m.app.SetSetup(setupNewHost))
	}, (*Model).addHost)
}

func (m *Model) setupAI(back *form, local bool) tea.Cmd {
	return task(m, func(context.Context) (app.AIDraft, error) {
		d, err := m.app.LoadAIDraft()
		if err != nil {
			return d, err
		}
		if d.Step == "" || d.Local != local {
			d.Local, d.Step = local, "address"
		}
		return d, errors.Join(m.app.SaveAIDraft(d), m.app.SetSetup(setupNewAI))
	}, func(m *Model, d app.AIDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		m.aiForm(&d, back, true)
		return nil
	})
}

// backToSetup shows the step of the first launch that a part was opened from.
func (m *Model) backToSetup(step string) tea.Cmd {
	m.screen = m.first
	return do(m, func(context.Context) error { return m.app.SetSetup(step) }, nil)
}

// setupGoesOn shows a later step of the first launch, once a part is finished.
func (m *Model) setupGoesOn(step string) tea.Cmd {
	f := m.first
	m.screen = f
	return f.store(m, step, func(m *Model) tea.Cmd { f.show(m, step); return nil })
}
