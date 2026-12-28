package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

var serverSteps = []string{"Server", "Prepare", "Check"}

// addServer asks about a new MCP server. It contacts it only for the check.
func (m *Model) addServer() tea.Cmd {
	return task(m, func(context.Context) (app.ServerDraft, error) { return m.app.LoadServerDraft() }, func(m *Model, d app.ServerDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		m.serverForm(&d, m.screen)
		return nil
	})
}

func (m *Model) serverForm(d *app.ServerDraft, back screen) {
	f := &form{steps: serverSteps, at: d.Step, typed: map[string]string{}, saved: d.Step != ""}
	f.save = func(step string) func(context.Context) error {
		c := *d
		c.Step, c.Tools = step, slices.Clone(d.Tools)
		return func(context.Context) error { return m.app.SaveServerDraft(c) }
	}
	f.leave = func(m *Model) tea.Cmd { m.screen = back; return nil }
	f.pages = func() []page { return m.serverPages(d) }
	f.done = func(m *Model) tea.Cmd {
		c := &serverCheck{d: d, from: f, back: back}
		c.tools = c.draftTools()
		m.screen = c
		return c.test(m)
	}
	if d.Step == "" || f.index(d.Step) < 0 {
		d.Step = "kind"
	}
	f.show(m, d.Step)
	m.screen = f
}

func (m *Model) serverPages(d *app.ServerDraft) []page {
	kinds := app.ServerKinds()
	choices := make([]option, len(kinds))
	for i, k := range kinds {
		choices[i] = option{value: k.Kind, label: k.Title, help: k.About}
	}
	kind := page{id: "kind", step: "Server", title: "Which tool do you want to connect?", help: "The agent can use it alongside its own actions.", choices: choices,
		chosen: func() string {
			if d.Preset == "" {
				return app.Burp
			}
			return string(d.Preset)
		},
		able: func(s string) error {
			if s == string(d.Preset) {
				return nil
			}
			return m.app.SetServerKind(&d.Server, s)
		},
		pick: func(string) string { return "" }}
	place := page{id: "place", step: "Server", path: app.PathInCommand, title: "What is its address or command?", placeholder: "127.0.0.1:9000/mcp",
		help: "An address is for a program that runs already. A command is started by Rogue, on this computer, without your keys.",
		tip:  "Only add a server you trust. Rogue limits what the agent may do with it, not what the program does by itself.",
		get:  func() string { return app.ServerPlace(d.Server) }, set: func(s string) error { return m.app.SetServerPlace(&d.Server, s) }}
	token := page{id: "token", step: "Prepare", title: "Does it need a token?", help: "Some servers only answer with one. It works like a password. Leave this empty if it needs none.", secret: true, optional: true, next: "done",
		tip: "Saved in this computer’s keychain. It’s only ever sent to " + app.Escape(d.Where()) + ".", get: func() string { return "" },
		set: func(s string) error {
			if s == "" && d.TokenID != "" {
				return nil // the one from before
			}
			return m.app.SetToken(&d.Server, s)
		}}
	if string(d.Preset) == app.OtherServer {
		name := page{id: "name", step: "Server", title: "What should Rogue call it?", help: "This is how you and the agent tell it from others.", placeholder: "My server",
			get: func() string { return d.Name }, set: func(s string) error { return m.app.SetServerName(&d.Server, s) }}
		if len(d.Command) > 0 { // a command gets no token
			name.next = "done"
			return []page{kind, place, name}
		}
		return []page{kind, place, name, token}
	}
	place.hidden, place.next, place.step = true, "prepare", "Prepare"
	place.title, place.tip = "Where is "+d.Name+"?", ""
	prepare := page{id: "prepare", step: "Prepare", title: "Get " + d.Name + " ready", next: "done", change: "place"}
	if string(d.Preset) == app.Burp {
		place.help, place.placeholder = "The address in Burp’s MCP tab. It has to be on this computer.", "127.0.0.1:9876"
		prepare.help = "Do these in Burp, in the MCP tab."
		prepare.tasks = []option{{label: "Turn on “Enabled”", help: "Lets Rogue connect"}, {label: "Turn on “Enable tools that can edit your config”", help: "Lets Rogue send Burp’s traffic through its firewall"},
			{label: "Allow the hosts you’re testing", help: "Otherwise Burp stops to ask while the agent works"}}
		prepare.tip = "Rogue looks for Burp at " + d.Where() + "."
	} else {
		place.placeholder = "ghidra-mcp --ghidra-server http://127.0.0.1:8080/"
		prepare.help = "Rogue knows the tools of GhidraMCP by LaurieWired. It installs nothing."
		prepare.tasks = []option{{label: "Install GhidraMCP, its extension and its command", help: "Its own page says how"}, {label: "Open your program in Ghidra’s CodeBrowser", help: "The extension answers while it is open"},
			{label: "Check the address in the command below", help: "It is where the extension listens"}}
		prepare.tip = "Rogue starts: " + app.ServerPlace(d.Server)
	}
	return []page{kind, prepare, place}
}

// serverCheck connects once, shows what the server offers, and saves it.
type serverCheck struct {
	d     *app.ServerDraft
	from  *form
	back  screen
	ok    bool
	err   string
	odd   []string // tools Rogue does not take
	tools toolList
}

// draftTools changes only the answers.
func (c *serverCheck) draftTools() toolList {
	kept := func(m *Model) tea.Cmd {
		d := *c.d
		d.Tools = slices.Clone(d.Tools)
		return do(m, func(context.Context) error { return m.app.SaveServerDraft(d) }, nil)
	}
	return toolList{
		allow: func(m *Model, _ app.Server, tool string, on bool) tea.Cmd {
			if err := c.d.Allow(tool, on); err != nil {
				return m.problem(err)
			}
			return kept(m)
		},
		label: func(m *Model, _ app.Server, tool, label string, sure bool, asked func(*Model) tea.Cmd) tea.Cmd {
			return m.labelled(app.SetToolLabel(&c.d.Server, tool, label, sure), asked, kept)
		},
	}
}

func (c *serverCheck) typing() bool { return false }

func (c *serverCheck) test(m *Model) tea.Cmd {
	c.ok, c.err = false, ""
	s := c.d.Server
	s.Tools = slices.Clone(s.Tools)
	m.busy = "Connecting to " + s.Name + "…"
	return task(m, func(ctx context.Context) ([]string, error) { return m.app.CheckServer(ctx, &s) }, func(m *Model, odd []string, err error) tea.Cmd {
		m.busy = ""
		if err != nil {
			c.err = sentence(err.Error())
			return nil
		}
		c.d.Server, c.odd, c.ok = s, odd, true
		return nil
	})
}

func (c *serverCheck) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	last := func(m *Model) tea.Cmd {
		pages := c.from.pages()
		id := pages[len(pages)-1].id
		if c.from.index("prepare") >= 0 {
			id = "prepare"
		}
		c.from.show(m, id)
		m.screen = c.from
		return nil
	}
	if c.ok {
		if cmd, used := c.tools.key(m, c.d.Server, k); used {
			return cmd
		}
	}
	switch k.String() {
	case "esc":
		return last(m)
	case "e":
		c.from.show(m, "place")
		m.screen = c.from
	case "t":
		return c.test(m)
	case "enter":
		if !c.ok {
			return c.test(m)
		}
		s := c.d.Server
		return do(m, func(context.Context) error { return m.app.AddServer(s) }, func(m *Model) tea.Cmd {
			m.screen = c.back
			said := tea.Batch(m.say(s.Name+" is in your list. It is off in every workspace until you switch it on there."), m.serverSkills(s))
			if back, ok := c.back.(*settings); ok {
				return tea.Batch(back.load(m), said)
			}
			return said
		})
	}
	return nil
}

// serverSkills gets the guides about a server. The server works without them.
func (m *Model) serverSkills(s app.Server) tea.Cmd {
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, m.app.ServerSkills(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if err != nil {
			return m.tell(s.Name+" is in your list, but its skills are not here yet. "+sentence(err.Error()), true)
		}
		if page, ok := m.screen.(*settings); ok {
			return page.skills.load(m)
		}
		return nil
	})
}

func (c *serverCheck) draw(m *Model, w, h int) []string {
	l, s := m.look, c.d.Server
	rows := m.head(w, nil, (&form{steps: serverSteps}).stepLine(l, page{step: "Check"}, w))
	bw := min(76, w-4)
	var body []string
	add := func(rows ...string) { body = append(body, rows...) }
	left := []hint{{"enter", "try again"}, {"e", "change the address"}}
	room := h - 4
	switch {
	case c.ok:
		add(wrap(s.Name+" is connected", bw, l.bold)...)
		add(wrap("It stays off until you turn it on for a workspace.", bw, l.dim)...)
		left = []hint{{"enter", "save"}, {"space", "tool on or off"}, {"l", "change a label"}, {"t", "test again"}}
	case c.err != "":
		add(wrap("That did not work", bw, l.bold)...)
		add(wrap(c.err, bw, l.danger)...)
		if s.UsesProxy() {
			add(wrap("Is Burp open, with “Enabled” on in its MCP tab?", bw, l.dim)...)
		}
	default:
		add(wrap("Connecting to "+s.Name, bw, l.bold)...)
		add(wrap("Rogue only asks which tools it has.", bw, l.dim)...)
	}
	place := "Address"
	if len(s.Command) > 0 {
		place = "Command"
	}
	add("", l.fact(bw, place, span{app.ServerPlace(s), l.plain}), l.fact(bw, "Traffic", traffic(l, s.UsesProxy())))
	if c.ok {
		var after []string
		note := "Everything Burp sends goes through Rogue’s firewall, including your own browsing in it. One workspace at a time."
		if !s.UsesProxy() {
			note = "Nothing on the network holds this server to your scope. If a tool may reach a target, Assist asks each time and Autonomous leaves it out."
		}
		if room >= 20 {
			after = append([]string{""}, wrap(note, bw, l.dim)...)
		}
		if len(c.odd) > 0 {
			after = append(append(after, ""), wrap("! Rogue does not take "+plural(len(c.odd), "tool", "tools")+": "+strings.Join(c.odd, "; "), bw, l.attention)...)
			after = after[:min(len(after), 6)]
		}
		add("")
		add(c.tools.draw(m, s, bw, max(3, min(24, room-len(body)-len(after))), true)...)
		add(after...)
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, []hint{{"?", "explain"}, {"esc", "back"}})...)
}

func (c *serverCheck) explain(*Model) explanation {
	return explanation{title: "MCP server", kind: "question", text: "Rogue asked the server which tools it has. The label of a tool says what it does to a target, and that decides when you are asked. Labels come from Rogue or from you, never from the server.",
		matters: "A wrong label could let the agent reach a target without a question", next: "If you are not sure about a tool, leave it off."}
}
