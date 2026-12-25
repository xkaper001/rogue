package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// settings holds what applies everywhere. Every change is saved by itself.
type settings struct {
	from   screen
	page   int
	list   []app.ToolsHost
	loaded bool
	at     int // 0 is this computer
	top    int
	away   int
	open   bool // a small window shows the details
}

var settingPages = []string{"Tools hosts", "While I’m away"}

func (m *Model) openSettings(page int) tea.Cmd {
	s := &settings{from: m.screen, page: page}
	if old, ok := m.screen.(*settings); ok {
		s.from = old.from
	}
	m.screen = s
	return s.load(m)
}

func (s *settings) load(m *Model) tea.Cmd {
	return task(m, func(context.Context) ([]app.ToolsHost, error) { return m.app.Hosts() }, func(m *Model, list []app.ToolsHost, err error) tea.Cmd {
		s.list, s.loaded, s.away = list, true, m.app.Away()
		if s.at = max(0, min(s.at, len(list))); s.page == 1 {
			s.at = awayAt(s.away)
		}
		if err != nil {
			return m.problem(err)
		}
		return nil
	})
}

func (s *settings) typing() bool { return false }

func (s *settings) chosen() (app.ToolsHost, bool) {
	if s.at == 0 || s.at > len(s.list) {
		return app.ToolsHost{}, false
	}
	return s.list[s.at-1], true
}

// awayChoices are how long tools on another host go on without Rogue.
var awayChoices = []struct {
	minutes int
	label   string
}{{5, "after 5 minutes"}, {0, "after 30 minutes"}, {120, "after 2 hours"}, {480, "after 8 hours"}, {-1, "never, always let them finish"}}

func awayAt(minutes int) int {
	for i, c := range awayChoices {
		if c.minutes == minutes {
			return i
		}
	}
	return 1
}

func (s *settings) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	count := len(s.list) + 1
	if s.page == 1 {
		count = len(awayChoices)
	}
	if at, ok := move(k, s.at, count); ok {
		s.at = at
		return nil
	}
	switch k.String() {
	case "esc":
		if s.open {
			s.open = false
			return nil
		}
		m.screen = s.from
		return nil
	case "tab", "shift+tab":
		s.page, s.at, s.top = 1-s.page, 0, 0
		if s.page == 1 {
			s.at = awayAt(s.away)
		}
		return nil
	}
	if s.page == 1 {
		if k.String() != "enter" {
			return nil
		}
		c := awayChoices[s.at]
		return do(m, func(context.Context) error { return m.app.SetAway(c.minutes) }, func(m *Model) tea.Cmd {
			s.away = c.minutes
			return m.say("Saved. It counts for tools that start from now on.")
		})
	}
	h, remote := s.chosen()
	switch k.String() {
	case "n":
		return m.addHost()
	case "t":
		if remote {
			return m.setUpHost(h.Name, h.User)
		}
	case "d":
		name := h.Name
		if !remote {
			name = ""
		}
		return do(m, func(context.Context) error { return m.app.DefaultHost(name) }, func(m *Model) tea.Cmd {
			return tea.Batch(s.load(m), m.say("New workspaces run their tools on "+s.name(name)+"."))
		})
	case "enter":
		s.open = m.w < twoPanes && !s.open
	case "u":
		return s.use(m, h.Name)
	case "x":
		if !remote {
			return nil
		}
		return m.ask(question{title: "Remove " + h.Name + " from your tools hosts?", help: "Rogue forgets it and its key. Nothing changes on the machine itself. A workspace that uses it asks you to choose another one.",
			yes: "Remove", no: "Keep", then: func(m *Model) tea.Cmd {
				return do(m, func(context.Context) error { return m.app.RemoveHost(h.Name) }, s.load)
			}})
	}
	return nil
}

func (s *settings) name(host string) string {
	if host == "" {
		return "this computer"
	}
	return host
}

// use changes where the tools of the open workspace run.
func (s *settings) use(m *Model, name string) tea.Cmd {
	w := m.work
	if w == nil {
		return m.say("Press d to use it for new workspaces, or open a workspace first.")
	}
	if h := w.ws.Host(); h.Name == s.name(name) {
		return m.say(w.snap.Name + " runs its tools there already.")
	}
	return m.ask(question{title: "Run the tools of " + w.snap.Name + " on " + s.name(name) + "?", help: "Rogue opens the workspace again for that. Your scope and results stay as they are.", yes: "Yes", no: "No",
		then: func(m *Model) tea.Cmd {
			return do(m, func(ctx context.Context) error { return w.ws.UseHost(ctx, name) }, func(m *Model) tea.Cmd { return m.open(w.ws.Folder()) })
		}})
}

func (s *settings) draw(m *Model, w, h int) []string {
	l := m.look
	rows := append(m.head(w, []span{{"Settings", l.bold}}, []span{{"applies everywhere", l.dim}}), l.tabs(w, "", settingPages, s.page, "")...)
	body := h - len(rows) - 2
	keys := []hint{{"enter", "change"}, {"↑↓", "choose"}}
	if s.page == 0 {
		rows = append(rows, l.split(w, body, w/2, s.open, func(w, h int) []string { return s.drawHosts(m, w, h) }, func(w, h int) []string { return s.drawHost(m, w, h) })...)
		keys = []hint{{"n", "add host"}, {"d", "make default"}}
		if _, remote := s.chosen(); remote {
			keys = append(keys, hint{"t", "test"}, hint{"x", "remove"})
		}
		if w < twoPanes && !s.open {
			keys = append([]hint{{"enter", "details"}}, keys...)
		}
		if m.work != nil {
			keys = append([]hint{{"u", "use here"}}, keys...)
		}
	} else {
		rows = append(rows, inset(block(s.drawAway(m, min(80, w-4)), w-4, body), 2)...)
	}
	return append(rows, l.footer(w, append(keys, hint{"tab", "next page"}), []hint{{"esc", "close"}})...)
}

func (s *settings) drawHosts(m *Model, w, h int) []string {
	l := m.look
	out := append([]string{""}, wrap("Where your tools run. Any Linux machine you can reach over SSH.", w, l.dim)...)
	out = append(out, "")
	if !s.loaded {
		return append(out, l.dim.Render(" Reading the list…"))
	}
	hasDefault := false
	for _, x := range s.list {
		hasDefault = hasDefault || x.Default
	}
	room := max(1, (h-len(out)-1)/2)
	s.top = window(s.top, s.at, len(s.list)+1, room)
	for i := s.top; i < min(len(s.list)+1, s.top+room); i++ {
		name, help, isDefault := "this computer", "no SSH needed", !hasDefault
		if i > 0 {
			x := s.list[i-1]
			name, help, isDefault = x.Name, "checked "+ago(x.Checked, m.opts.Now()), x.Default
		}
		if isDefault {
			help += ", default"
		}
		right := ""
		if m.work != nil && m.work.ws.Host().Name == name {
			right = "used here"
		}
		out = append(out, l.row(w, i == s.at, []span{{name, l.plain}}, []span{{right, l.good}}), l.under(w, i == s.at, help))
	}
	return out
}

func (s *settings) drawHost(m *Model, w, _ int) []string {
	l := m.look
	x, remote := s.chosen()
	out := []string{""}
	add := func(rows ...string) { out = append(out, rows...) }
	if !remote {
		add(l.bold.Render("this computer"))
		if on, _ := m.app.Options.Gateway(); on {
			add(l.fact(w, "Firewall", span{"starts with the first tool", l.plain}))
		} else {
			add(l.fact(w, "Firewall", span{"none, it needs Linux", l.attention}))
			add(wrap("Rogue checks each command, but nothing on the network stops a tool that goes elsewhere. A Linux machine does.", w, l.dim)...)
		}
		return out
	}
	user := x.User
	if user == "" {
		user = "as your SSH settings say"
	}
	add(l.bold.Render(x.Name), l.fact(w, "Signs in", span{user, l.plain}), l.fact(w, "Firewall", span{"starts with the first tool", l.plain}),
		l.fact(w, "Tools", span{itoa(len(x.Tools)) + " found", l.plain}))
	if x.Address != "" {
		add(l.fact(w, "Its address", span{x.Address, l.plain}))
	}
	add(diskLine(l, w, x.Encrypted)...)
	add("", l.dim.Render("Host key, confirmed by you"))
	add(wrapCommand(x.Fingerprint, w, l.plain)...)
	add("")
	add(wrap("Your case and your AI key are never sent there. Results are removed from it once they are copied here.", w, l.dim)...)
	return out
}

// diskLine warns when the disk of a host may not be encrypted.
func diskLine(l look, w int, encrypted string) []string {
	switch encrypted {
	case "yes":
		return []string{l.fact(w, "Disk", span{"encrypted", l.good})}
	case "no":
		return []string{l.fact(w, "Disk", span{"not encrypted", l.attention}), l.fact(w, "", span{"it holds results for a moment", l.dim})}
	}
	return []string{l.fact(w, "Disk", span{"cannot tell if it is encrypted", l.attention}), l.fact(w, "", span{"it holds results for a moment", l.dim})}
}

func (s *settings) drawAway(m *Model, w int) []string {
	l := m.look
	out := append([]string{"", l.bold.Render("Stop scans when disconnected")}, wrap("For tools on another machine, when Rogue closes or the connection drops. Tools on this computer always stop with Rogue.", w, l.dim)...)
	out = append(out, "")
	for i, c := range awayChoices {
		right := ""
		if c.minutes == s.away {
			right = "now"
		}
		out = append(out, l.row(w, i == s.at, []span{{c.label, l.plain}}, []span{{right, l.good}}))
	}
	out = append(out, "", l.fact(w, "New scans", span{"none start until Rogue is connected", l.plain}))
	return append(out, l.fact(w, "Always", span{"each scan’s own time limit and your agreed hours still hold", l.plain}))
}

func (s *settings) explain(*Model) explanation {
	if s.page == 1 {
		return explanation{title: "While I’m away", kind: "settings", text: "Tools on another machine can go on for a while without you. After that they are stopped, and what they found is kept there until Rogue collects it.",
			next: "Choose how long, then press enter."}
	}
	return explanation{title: "Tools hosts", kind: "settings", text: "A tools host is the machine your tools run on. On Linux, Rogue puts a firewall around every tool, so that it cannot leave your scope.",
		matters: "On a Mac nothing on the network enforces the scope", next: "Press n to add a Linux machine that you can reach over SSH."}
}
