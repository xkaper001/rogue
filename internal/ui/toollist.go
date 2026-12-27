package ui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// toolList shows what each tool of a server may do. The two functions change a
// server that is saved, or one that is being added.
type toolList struct {
	at, top int
	allow   func(m *Model, s app.Server, tool string, on bool) tea.Cmd
	label   func(m *Model, s app.Server, tool, label string, sure bool, asked func(*Model) tea.Cmd) tea.Cmd
}

// offered lists the tools that the agent could get, and counts the others.
func offered(s app.Server) (list []app.ServerTool, never int) {
	for _, t := range s.Tools {
		if s.Never(t.Name) {
			never++
			continue
		}
		list = append(list, t)
	}
	return list, never
}

func (t *toolList) chosen(s app.Server) (app.ServerTool, bool) {
	list, _ := offered(s)
	if t.at = max(0, min(t.at, len(list)-1)); len(list) == 0 {
		return app.ServerTool{}, false
	}
	return list[t.at], true
}

var labelHelp = map[string]string{
	"passive": "It sends nothing to a target. The agent uses it without asking.", "active": "It reaches a target. Assist asks you each time.",
	"intrusive": "It attacks, guesses or changes data. Assist asks you each time.",
}

func (t *toolList) key(m *Model, s app.Server, k tea.KeyPressMsg) (tea.Cmd, bool) {
	list, _ := offered(s)
	if at, ok := move(k, t.at, len(list)); ok {
		t.at = max(0, at)
		return nil, true
	}
	x, ok := t.chosen(s)
	if !ok {
		return nil, false
	}
	switch k.String() {
	case "space":
		return t.allow(m, s, x.Name, !x.Allowed), true
	case "l":
		p := &menu{title: "What does “" + s.Title(x.Name) + "” do?", help: "This decides when you are asked. The server never decides it.", since: m.opts.Now()}
		for i, name := range app.Labels {
			if name == string(x.Risk()) {
				p.at = i
			}
			p.items = append(p.items, menuItem{sentence(name), labelHelp[name], func(m *Model) tea.Cmd { return t.setLabel(m, s, x.Name, name) }})
		}
		m.push(p)
		return nil, true
	}
	return nil, false
}

// setLabel asks again before a label goes down.
func (t *toolList) setLabel(m *Model, s app.Server, tool, label string) tea.Cmd {
	return t.label(m, s, tool, label, false, func(m *Model) tea.Cmd {
		return m.ask(question{title: "Count “" + s.Title(tool) + "” as only " + label + "?", help: "The agent then uses it with fewer questions. Only do this if you know what the tool does. The server can’t be trusted to say.",
			yes: "Yes, lower it", no: "No", then: func(m *Model) tea.Cmd { return t.label(m, s, tool, label, true, nil) }})
	})
}

func (m *Model) labelled(err error, asked func(*Model) tea.Cmd, next func(*Model) tea.Cmd) tea.Cmd {
	switch {
	case errors.Is(err, app.ErrLower) && asked != nil:
		return asked(m)
	case err != nil:
		return m.problem(err)
	}
	return next(m)
}

func toolHelp(s app.Server, t app.ServerTool) (string, bool) {
	title := s.Title(t.Name)
	switch {
	case t.Changed:
		return "changed since you allowed it, so it is off", true
	case !t.Allowed:
		return "off until you allow it here", false
	case t.Risk() == "passive" && s.UsesProxy() && (strings.HasPrefix(title, "Read ") || strings.HasPrefix(title, "Search ")):
		return "looks at what’s already saved", false
	case t.Risk() == "passive":
		return "reaches no target", false
	case s.UsesProxy():
		return "reaches a target", false
	}
	return "may reach a target", false
}

// draw fills at most room lines.
func (t *toolList) draw(m *Model, s app.Server, w, room int, active bool) []string {
	l := m.look
	list, never := offered(s)
	var out []string
	if len(list) == 0 {
		out = append(out, l.dim.Render("It offers no tools the agent can use."))
	}
	if never > 0 {
		room--
	}
	each := 1
	if room >= 8 {
		each = 2
	}
	t.chosen(s)
	show := max(1, room/each)
	if len(list) > show {
		show = max(1, (room-1)/each)
	}
	t.top = window(t.top, t.at, len(list), show)
	for i := t.top; i < min(len(list), t.top+show); i++ {
		x, on := list[i], active && i == t.at
		box := span{"[ ] ", l.dim}
		if x.Allowed {
			box = span{"[x] ", l.good}
		}
		help, bad := toolHelp(s, x)
		right := []span{{string(x.Risk()), l.dim}}
		if bad {
			right = []span{{"changed", l.attention}, {" " + string(x.Risk()), l.dim}}
		}
		out = append(out, l.row(w, on, []span{box, {s.Title(x.Name), l.plain}}, right))
		if each == 2 {
			out = append(out, l.under(w, on, "    "+help))
		}
	}
	if len(list) > show {
		out = append(out, l.dim.Render("   "+itoa(t.at+1)+" of "+itoa(len(list))))
	}
	if never > 0 {
		out = append(out, wrap(plural(never, "more tool changes or shows", "more tools change or show")+" its own settings. The agent never gets them.", w, l.dim)...)
	}
	return out
}

// savedTools is a toolList for a server in the list. Again loads the list.
func savedTools(again func(*Model) tea.Cmd) toolList {
	return toolList{
		allow: func(m *Model, s app.Server, tool string, on bool) tea.Cmd {
			return do(m, func(context.Context) error { return m.app.AllowTool(s.ID, tool, on) }, again)
		},
		label: func(m *Model, s app.Server, tool, label string, sure bool, asked func(*Model) tea.Cmd) tea.Cmd {
			return task(m, func(context.Context) (struct{}, error) {
				return struct{}{}, m.app.LabelTool(s.ID, tool, label, sure)
			}, func(m *Model, _ struct{}, err error) tea.Cmd { return m.labelled(err, asked, again) })
		},
	}
}
