package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// What can be changed on the privacy page, in order.
const (
	askLine = iota
	aliasLine
	privacyLines
)

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func (m *Model) setStyle(name string) tea.Cmd {
	return do(m, func(context.Context) error {
		c, err := m.app.AgentChoices()
		if err != nil {
			return err
		}
		c.Style = name
		return m.app.SetAgentChoices(c)
	}, func(m *Model) tea.Cmd {
		if c, ok := m.screen.(*chat); ok {
			c.style = name
		}
		return m.say("The agent gives " + name + " answers from now on.")
	})
}

func (s *settings) privacyKey(m *Model) tea.Cmd {
	c := s.choices
	save := func(m *Model) tea.Cmd {
		return do(m, func(context.Context) error { return m.app.SetAgentChoices(c) }, func(m *Model) tea.Cmd {
			s.choices = c
			return m.say("Saved.")
		})
	}
	if s.at == aliasLine {
		c.Aliases = !c.Aliases
		return save(m)
	}
	if c.Ask = !c.Ask; c.Ask {
		return save(m)
	}
	return m.ask(question{title: "Share evidence without asking?", help: "Results then go to your AI service before you have seen what is in them. Passwords are still hidden, but hiding can miss unusual formats.", yes: "Share without asking", no: "Keep asking", then: save})
}

func (s *settings) drawPrivacy(m *Model, w, _ int) []string {
	l, c := m.look, s.choices
	fixed := func(label, value string) string {
		return ends(w, nil, []span{{"   " + label, l.dim}}, []span{{value + " ", l.dim}})
	}
	line := func(i int, label, value, help string) []string {
		return []string{l.row(w, s.at == i, []span{{label, l.plain}}, []span{{value, l.good}}), l.under(w, s.at == i, help)}
	}
	out := []string{"", l.bold.Render("What the AI can see")}
	out = append(out, line(askLine, "Ask before sharing evidence", onOff(c.Ask), "You see the exact text first")...)
	out = append(out, line(aliasLine, "Replace names with aliases", onOff(c.Aliases), "10.0.0.5 becomes HOST-1")...)
	return append(out, fixed("Hide passwords and keys", "always on"), fixed("Excluded systems", "never shared"), fixed("Pictures", "never shared"),
		"", l.bold.Render("What’s kept"), fixed("Chats with the agent", "until you delete them"), fixed("Command history", "with the workspace"), fixed("Usage reports to Rogue’s makers", "none"))
}

func (s *settings) drawExample(m *Model, w, _ int) []string {
	l := m.look
	out := []string{"", l.bold.Render("Example")}
	for _, x := range [][3]string{{"What you see", "Signed in to 10.0.0.5", "password: hunter2"}, {"What the AI sees now", "Signed in to 10.0.0.5", "password: [hidden]"}, {"With aliases on", "Signed in to HOST-1", "password: [hidden]"}} {
		if x[0] == "What the AI sees now" && s.choices.Aliases {
			continue
		}
		out = append(out, "", l.dim.Render(x[0]), l.plain.Render(x[1]), l.plain.Render(x[2]))
	}
	return append(append(out, ""), wrap("Hiding is automatic and can miss unusual formats. That is why Rogue asks before it shares.", w, l.dim)...)
}

// skillList is the page with the guides.
type skillList struct {
	list    []app.Skill
	loaded  bool
	why     string // why there is nothing to install
	at, top int
}

func (s *skillList) load(m *Model) tea.Cmd {
	return task(m, func(context.Context) ([]app.Skill, error) { list, _, err := m.app.Skills(); return list, err }, func(_ *Model, list []app.Skill, err error) tea.Cmd {
		s.list, s.loaded, s.why = list, true, ""
		if s.at = max(0, min(s.at, len(list)-1)); err != nil {
			s.why = sentence(err.Error()) + "."
		}
		return nil
	})
}

func (s *skillList) key(m *Model, back *settings, k tea.KeyPressMsg) tea.Cmd {
	if at, ok := move(k, s.at, len(s.list)); ok {
		s.at = max(0, at)
		return nil
	}
	saved := func(text string) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd { return tea.Batch(s.load(m), m.say(text)) }
	}
	if k.String() == "u" {
		ws := (*app.Workspace)(nil)
		if m.work != nil {
			ws = m.work.ws
		}
		m.busy = "Getting the list of skills…"
		return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, m.app.UpdateSkills(ctx, ws) }, func(m *Model, _ struct{}, err error) tea.Cmd {
			if m.busy = ""; err != nil {
				return m.problem(err)
			}
			return saved("Your skills are up to date.")(m)
		})
	}
	if len(s.list) == 0 {
		return nil
	}
	x := s.list[s.at]
	switch k.String() {
	case "space":
		if !x.Have {
			return m.say("Press i to install it first.")
		}
		return do(m, func(context.Context) error { return m.app.SwitchSkill(x.ID, !x.On) }, saved(x.Title+" is "+onOff(!x.On)+" now."))
	case "i":
		if x.Have && x.Newer == "" {
			return m.say("It is installed already.")
		}
		return do(m, func(ctx context.Context) error { return m.app.InstallSkill(ctx, x.ID) }, saved(x.Title+" is installed."))
	case "enter":
		if m.w < twoPanes && !back.open {
			back.open = true
			return nil
		}
		if !x.Have {
			return m.say("Press i to install it first.")
		}
		p := &menu{title: "Which guide?", since: m.opts.Now()}
		for _, g := range x.Skills {
			p.items = append(p.items, menuItem{g.Name, g.Description, func(m *Model) tea.Cmd {
				return task(m, func(context.Context) (string, error) { return m.app.ReadSkill(g.Name) }, func(m *Model, text string, err error) tea.Cmd {
					if err != nil {
						return m.problem(err)
					}
					return m.read(reader{title: g.Name, help: g.Description, text: text})
				})
			}})
		}
		if len(p.items) == 1 {
			return p.items[0].then(m)
		}
		m.push(p)
	}
	return nil
}

func (s *skillList) keys() []hint {
	keys := []hint{{"u", "update all"}}
	if len(s.list) > 0 {
		keys = append([]hint{{"space", "on or off"}, {"enter", "read"}, {"i", "install"}}, keys...)
	}
	return keys
}

func (s *skillList) draw(m *Model, w, h int) []string {
	l := m.look
	out := append([]string{""}, wrap("Short guides the agent reads when it needs them.", w, l.dim)...)
	out = append(out, "")
	if !s.loaded {
		return append(out, l.dim.Render(" Reading the list…"))
	}
	if len(s.list) == 0 {
		out = append(out, l.bold.Render("No skills yet"))
		if s.why != "" {
			return append(out, wrap(s.why, w, l.attention)...)
		}
		return append(out, wrap("The agent works without them. Press u to look for some.", w, l.dim)...)
	}
	room := max(1, (h-len(out)-1)/2)
	s.top = window(s.top, s.at, len(s.list), room)
	for i := s.top; i < min(len(s.list), s.top+room); i++ {
		x := s.list[i]
		right := span{onOff(x.On), l.dim}
		switch {
		case x.Newer != "":
			right = span{"update ready", l.attention}
		case !x.Have:
			right.text = "not installed"
		case x.On:
			right.style = l.good
		}
		out = append(out, l.row(w, i == s.at, []span{{x.Title, l.plain}}, []span{right}), l.under(w, i == s.at, x.Description))
	}
	return out
}

func (s *skillList) drawOne(m *Model, w, _ int) []string {
	l := m.look
	limits := append([]string{"", l.bold.Render("What skills can’t do")}, wrap("A skill is only advice. It can’t run anything, change your scope or skip an approval. Skills install by themselves when a matching tool is found, or when you add an MCP server they are about.", w, l.dim)...)
	if len(s.list) == 0 {
		return limits
	}
	x := s.list[s.at]
	out := []string{"", paint(w, nil, span{x.Title, l.bold}), l.fact(w, "Version", span{x.Version, l.plain}), l.fact(w, "Risk", span{x.Risk, l.plain}), l.fact(w, "Checked", span{"the list’s signature is valid", l.good}), ""}
	out = append(append(out, wrap(x.Description, w, l.plain)...), "", l.dim.Render("Includes"))
	for _, g := range x.Skills {
		out = append(out, paint(w, nil, span{g.Name, l.plain}))
	}
	return append(out, limits...)
}
