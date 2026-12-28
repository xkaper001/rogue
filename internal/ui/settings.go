package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// settings holds what applies everywhere. Every change is saved by itself.
type settings struct {
	from    screen
	page    int
	list    []app.ToolsHost
	loaded  bool
	at      int // 0 is this computer
	top     int
	away    awayList
	general general
	open    bool // a small window shows the details
	ai      aiList
	skills  skillList
	servers serverList
	learn   learning
	choices app.AgentChoices
}

var settingPages = []string{"General", "Appearance", "AI providers", "Tools hosts", "While I’m away", "Privacy", "Skills", "MCP servers", "Learning"}

// The pages, in the order of settingPages.
const (
	generalPage = iota
	lookPage
	aiPage
	hostsPage
	awayPage
	privacyPage
	skillsPage
	serversPage
	learningPage
)

func (m *Model) openSettings(page int) tea.Cmd {
	s := &settings{from: m.screen, page: page}
	if old, ok := m.screen.(*settings); ok {
		s.from = old.from
	}
	m.screen = s
	return s.load(m)
}

func (s *settings) load(m *Model) tea.Cmd {
	return tea.Batch(s.general.load(m), s.ai.load(m), s.loadHosts(m), s.away.load(m), s.skills.load(m), s.servers.load(m), s.learn.load(m), task(m, func(context.Context) (app.AgentChoices, error) { return m.app.AgentChoices() }, func(m *Model, c app.AgentChoices, err error) tea.Cmd {
		if s.choices = c; err != nil {
			return m.problem(err)
		}
		return nil
	}))
}

func (s *settings) loadHosts(m *Model) tea.Cmd {
	return task(m, func(context.Context) ([]app.ToolsHost, error) { return m.app.Hosts() }, func(m *Model, list []app.ToolsHost, err error) tea.Cmd {
		if s.list, s.loaded = list, true; s.page == hostsPage {
			s.at = max(0, min(s.at, len(list)))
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

func (s *settings) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "/" { // every page and setting has a line there
		return m.openSearch()
	}
	if key := k.String(); s.page == aiPage && key != "esc" && key != "tab" && key != "shift+tab" {
		return s.ai.key(m, s, k)
	} else if s.page == skillsPage && key != "esc" && key != "tab" && key != "shift+tab" {
		return s.skills.key(m, s, k)
	} else if s.page == serversPage && key != "esc" && key != "tab" && key != "shift+tab" {
		return s.servers.key(m, s, k)
	} else if s.page == learningPage && key != "esc" && key != "tab" && key != "shift+tab" {
		return s.learn.key(m, s, k)
	}
	count := len(s.list) + 1
	if s.page == privacyPage {
		count = privacyLines
	} else if list := s.lines(m); list != nil {
		count = len(list)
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
		by := 1
		if k.String() != "tab" {
			by = len(settingPages) - 1
		}
		s.page, s.at, s.top, s.open = (s.page+by)%len(settingPages), 0, 0, false
		return nil
	}
	if s.page == privacyPage {
		if k.String() == "enter" || k.String() == "space" {
			return s.privacyKey(m)
		}
		return nil
	}
	if list := s.lines(m); list != nil {
		if k.String() == "enter" || k.String() == "space" {
			return list[s.at].change(m)
		} else if s.page == awayPage {
			return s.away.key(m, s.at, k)
		}
		return nil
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
	case "i":
		if len(h.Tools) == 0 {
			return nil
		}
		names := slices.Sorted(slices.Values(h.Tools))
		return m.read(reader{title: "Tools on " + h.Name, help: "What Rogue found when it last looked. Press t to look again.", text: strings.Join(names, "\n")})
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

// lines are those of the pages that are only a list of choices.
func (s *settings) lines(m *Model) []choice {
	switch s.page {
	case generalPage:
		return s.general.choices(m)
	case lookPage:
		return lookChoices(m)
	case awayPage:
		return s.away.choices(m)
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
	switch s.page {
	case aiPage:
		rows = append(rows, l.split(w, body, w/2, s.open, func(w, h int) []string { return s.ai.drawList(m, w, h) }, func(w, h int) []string { return s.ai.drawOne(m, w, h) })...)
		keys = s.ai.keys(m, s.open)
	case hostsPage:
		rows = append(rows, l.split(w, body, w/2, s.open, func(w, h int) []string { return s.drawHosts(m, w, h) }, func(w, h int) []string { return s.drawHost(m, w, h) })...)
		keys = []hint{{"n", "add host"}, {"d", "make default"}}
		if h, remote := s.chosen(); remote {
			keys = append(keys, hint{"t", "test"}, hint{"x", "remove"})
			if len(h.Tools) > 0 {
				keys = append(keys, hint{"i", "see tools"})
			}
		}
		if w < twoPanes && !s.open {
			keys = append([]hint{{"enter", "details"}}, keys...)
		}
		if m.work != nil {
			keys = append([]hint{{"u", "use here"}}, keys...)
		}
	case privacyPage:
		rows = append(rows, l.split(w, body, w/2, false, func(w, h int) []string { return s.drawPrivacy(m, w, h) }, func(w, h int) []string { return s.drawExample(m, w, h) })...)
	case skillsPage:
		rows = append(rows, l.split(w, body, w/2, s.open, func(w, h int) []string { return s.skills.draw(m, w, h) }, func(w, h int) []string { return s.skills.drawOne(m, w, h) })...)
		keys = s.skills.keys()
	case serversPage:
		rows = append(rows, l.split(w, body, w/2, s.open, func(w, h int) []string { return s.servers.draw(m, s.open, w, h) }, func(w, h int) []string { return s.servers.drawOne(m, s.open, w, h) })...)
		keys = s.servers.keys(m, s.open)
	case learningPage:
		if w < twoPanes {
			lines := append(s.learn.draw(m, s, w-4), s.learn.drawDone(m, s, w-4)...)
			if s.at == learningLines { // the end has the chosen line
				lines = lines[max(0, len(lines)-body):]
			}
			rows = append(rows, inset(block(lines, w-4, body), 2)...)
		} else {
			rows = append(rows, l.split(w, body, w/2, false, func(w, _ int) []string { return s.learn.draw(m, s, w) }, func(w, _ int) []string { return s.learn.drawDone(m, s, w) })...)
		}
		keys = append(keys, hint{"e", "export"}, hint{"x", "delete"})
	case lookPage:
		rows = append(rows, l.split(w, body, w/2, false, func(w, h int) []string { return l.drawChoices(s.lines(m), s.at, w, h) }, func(w, _ int) []string { return m.drawPreview(w) })...)
	case generalPage:
		rows = append(rows, inset(block(l.drawChoices(s.lines(m), s.at, min(80, w-4), body), w-4, body), 2)...)
	default:
		rows = append(rows, inset(block(s.away.draw(m, s.at, min(80, w-4), body), w-4, body), 2)...)
		if m.work != nil {
			keys = []hint{{"enter", "change"}, {"w", "only in " + m.work.snap.Name}, {"↑↓", "choose"}}
		}
	}
	return append(rows, l.footer(w, append(keys, hint{"tab", "next page"}, hint{"/", "find a setting"}), []hint{{"esc", "close"}})...)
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

func (s *settings) explain(*Model) explanation {
	switch s.page {
	case generalPage:
		return explanation{title: "General", kind: "settings", text: "How Rogue starts and how you get around in it.", next: "Choose a line, then press enter to change it."}
	case lookPage:
		return explanation{title: "Appearance", kind: "settings", text: "How much moves, which symbols are drawn and how close the lines are. A change shows at once.", next: "Choose a line, then press enter to change it."}
	case aiPage:
		return explanation{title: "AI providers", kind: "settings", text: "The service whose model plans, explains and answers your questions. It only sees what Rogue sends it, without passwords and excluded systems. " + aboutLimits,
			matters: "Client data that goes to a service leaves your hands", next: "Press n to add one. An AI on this computer keeps everything here."}
	case privacyPage:
		return explanation{title: "Privacy", kind: "settings", text: "What leaves this computer when you use an AI. Passwords, keys, pictures and excluded systems never go, whatever you choose here.",
			matters: "Client data that goes to a service leaves your hands", next: "Open a chat and press ^P to read exactly what would be sent."}
	case skillsPage:
		return explanation{title: "Skills", kind: "settings", text: "A skill is a short guide that the agent reads when a task needs it. Rogue checks its signature first.",
			next: "Press enter to read one yourself."}
	case serversPage:
		return explanation{title: "MCP servers", kind: "settings", text: "An MCP server is another program that offers tools, such as Burp Suite. The agent may only use the tools that you allow here, and each call takes the same path as a command.",
			matters: "Only Burp sends its traffic through Rogue’s firewall. Any other server that reaches a target does so on its own", next: "Press n to add one. Then open a workspace, come back here, and press u."}
	case learningPage:
		return explanation{title: "Learning", kind: "settings", text: "How much help the coach gives, and what you have practised so far.", next: "Press l in a workspace to choose a lesson."}
	case awayPage:
		return explanation{title: "While I’m away", kind: "settings", text: "The agent works only while Rogue is open and this computer is awake. Tools on another machine can go on for a while without you. After that they are stopped, and what they found is kept there until Rogue collects it.",
			next: "Choose a line, then press enter to change it. The first two only fill in the brief, which you approve each time."}
	}
	return explanation{title: "Tools hosts", kind: "settings", text: "A tools host is the machine your tools run on. On Linux, Rogue puts a firewall around every tool, so that it cannot leave your scope.",
		matters: "On a Mac nothing on the network enforces the scope", next: "Press n to add a Linux machine that you can reach over SSH."}
}
