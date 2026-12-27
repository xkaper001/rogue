package ui

import (
	"context"
	"errors"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// serverList is the settings page with the MCP servers.
type serverList struct {
	list    []app.Server
	users   map[string]int
	left    []app.Server // they still point at Rogue's proxy, and nobody uses them
	loaded  bool
	at, top int
	tools   toolList
}

func (s *serverList) load(m *Model) tea.Cmd {
	type found struct {
		list, left []app.Server
		users      map[string]int
	}
	ws := (*app.Workspace)(nil)
	if m.work != nil {
		ws = m.work.ws
	}
	return task(m, func(ctx context.Context) (f found, err error) {
		var err1, err2, err3 error
		f.list, err1 = m.app.Servers()
		f.users, err2 = m.app.ServerUsers(ctx, ws)
		f.left, err3 = m.app.LeftBehind()
		return f, errors.Join(err1, err2, err3)
	}, func(m *Model, f found, err error) tea.Cmd {
		s.list, s.users, s.left, s.loaded = f.list, f.users, f.left, true
		s.at = max(0, min(s.at, len(s.list)-1))
		if s.tools.allow == nil {
			s.tools = savedTools(s.load)
		}
		if err != nil {
			return m.problem(err)
		}
		return nil
	})
}

// use is how a server is doing in the open workspace, if it is on.
func (m *Model) serverUse(id string) (app.ServerUse, bool) {
	if m.work == nil {
		return app.ServerUse{}, false
	}
	list := m.work.snap.Servers
	if i := slices.IndexFunc(list, func(u app.ServerUse) bool { return u.ID == id }); i >= 0 {
		return list[i], true
	}
	return app.ServerUse{}, false
}

func (s *serverList) isLeft(id string) bool {
	return slices.ContainsFunc(s.left, func(x app.Server) bool { return x.ID == id })
}

func (s *serverList) key(m *Model, back *settings, k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "n" {
		return m.addServer()
	}
	if len(s.list) == 0 {
		return nil
	}
	x := s.list[s.at]
	if back.open { // the tools have the keys
		if cmd, used := s.tools.key(m, x, k); used {
			return cmd
		}
		if t, ok := s.tools.chosen(x); ok && key == "enter" {
			return m.readTool(x, t.Name)
		}
	} else if at, ok := move(k, s.at, len(s.list)); ok {
		s.at, s.tools.at, s.tools.top = max(0, at), 0, 0
		return nil
	}
	switch key {
	case "enter":
		back.open = true
	case "space", "u":
		return m.useServer(x, s.load)
	case "t":
		m.busy = "Looking at " + x.Name + "…"
		return task(m, func(ctx context.Context) ([]string, error) { return m.app.TestServer(ctx, x.ID) }, func(m *Model, odd []string, err error) tea.Cmd {
			if m.busy = ""; err != nil {
				return m.problem(err)
			}
			said := m.say(x.Name + " answers. New and changed tools are off until you allow them.")
			if len(odd) > 0 {
				said = m.tell("Rogue does not take "+plural(len(odd), "tool", "tools")+" of "+x.Name+": "+strings.Join(odd, "; "), true)
			}
			return tea.Batch(s.load(m), said)
		})
	case "r":
		if s.isLeft(x.ID) {
			return m.askOldSettings(x, s.load)
		}
	case "x":
		return s.remove(m, x)
	}
	return nil
}

func (m *Model) readTool(s app.Server, tool string) tea.Cmd {
	m.busy = "Asking " + s.Name + " about it…"
	return task(m, func(ctx context.Context) (string, error) { return m.app.ReadTool(ctx, s, tool) }, func(m *Model, text string, err error) tea.Cmd {
		if m.busy = ""; err != nil {
			return m.problem(err)
		}
		return m.read(reader{title: tool, help: "These are the words of " + s.Name + ". Nobody checked them, and they change nothing here.", text: text})
	})
}

func (s *serverList) remove(m *Model, x app.Server) tea.Cmd {
	if _, on := m.serverUse(x.ID); on {
		return m.say("Press u to switch it off here first.")
	}
	if s.isLeft(x.ID) {
		return m.askOldSettings(x, s.load)
	}
	return m.ask(question{title: "Remove " + x.Name + " from your servers?", help: "Rogue forgets it, its token and what you allowed. Nothing changes in the program itself.", yes: "Remove", no: "Keep",
		then: func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return m.app.RemoveServer(x.ID) }, s.load)
		}})
}

// useServer switches a server on or off in the open workspace.
func (m *Model) useServer(x app.Server, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	if w == nil {
		return m.say("Open a workspace first. A server is switched on for one workspace at a time.")
	}
	if _, on := m.serverUse(x.ID); on {
		return m.change(func(ctx context.Context) error { return w.ws.UseServer(ctx, x.ID, false) }, func(m *Model) tea.Cmd {
			w.snap.Servers = slices.DeleteFunc(slices.Clone(w.snap.Servers), func(u app.ServerUse) bool { return u.ID == x.ID })
			return tea.Batch(next(m), m.say(x.Name+" is off in "+w.snap.Name+"."), m.leftBehind(next))
		})
	}
	help := x.Name + " is outside Rogue’s firewall. If a tool of it may reach a target, you are asked each time, and Autonomous leaves it out."
	if x.UsesProxy() {
		help = "Rogue changes its network settings, so that everything it sends goes through Rogue’s firewall, your own browsing in it too. It keeps the old settings, and asks before it gives them back."
		if on, _ := w.ws.Gateway(); !on {
			help = "The agent can only read here. To send anything, this needs Rogue’s firewall, so add a Linux machine in Tools hosts first."
		}
	}
	return m.ask(question{title: "Use " + x.Name + " in " + w.snap.Name + "?", help: help, yes: "Use it", no: "No", then: func(m *Model) tea.Cmd {
		delete(m.askedOld, x.ID)
		return m.change(func(ctx context.Context) error { return w.ws.UseServer(ctx, x.ID, true) }, func(m *Model) tea.Cmd { return m.connectServer(x, next) })
	}})
}

// connectServer connects to a server that is on. One that uses the traffic proxy
// needs the tools host for it, and that may ask for a password.
func (m *Model) connectServer(x app.Server, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	connect := func(m *Model) tea.Cmd {
		m.busy = "Connecting to " + x.Name + "…"
		return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, w.ws.ConnectServer(ctx, x.ID) }, func(m *Model, _ struct{}, err error) tea.Cmd {
			m.busy = ""
			said := m.say(x.Name + " is connected.")
			if err != nil {
				said = m.problem(err)
			}
			return tea.Batch(w.reload(m), next(m), said)
		})
	}
	if on, _ := w.ws.Gateway(); !x.UsesProxy() || !on {
		return connect(m)
	}
	ready := func(m *Model) tea.Cmd {
		if w.ws.Ready() {
			return connect(m)
		}
		return m.prepare(x.Name+" is not connected. ", connect)
	}
	if w.ws.Host().Remote {
		return m.agreeHost(ready)
	}
	return ready(m)
}

// leftBehind asks, once, about each server that still points at Rogue's proxy
// and that nobody uses any more.
func (m *Model) leftBehind(next func(*Model) tea.Cmd) tea.Cmd {
	return task(m, func(context.Context) ([]app.Server, error) { return m.app.LeftBehind() }, func(m *Model, list []app.Server, err error) tea.Cmd {
		if err != nil {
			return tea.Batch(next(m), m.problem(err))
		}
		for _, x := range list {
			if _, on := m.serverUse(x.ID); on || m.askedOld[x.ID] {
				continue
			}
			return m.askOldSettings(x, func(m *Model) tea.Cmd { return m.leftBehind(next) })
		}
		return next(m)
	})
}

// askOldSettings asks what becomes of the settings a server had before Rogue used
// it. Without an answer nothing changes.
func (m *Model) askOldSettings(x app.Server, next func(*Model) tea.Cmd) tea.Cmd {
	if m.askedOld == nil {
		m.askedOld = map[string]bool{}
	}
	m.askedOld[x.ID] = true
	m.push(&menu{title: x.Name + " still points at Rogue’s firewall", help: "Nobody uses it in Rogue now, so it has no connection. With its old network settings, tabs that are open in it could reach targets directly.", since: m.opts.Now(), closed: next, items: []menuItem{
		{"Leave it without a connection", "Rogue asks again the next time it opens.", next},
		{"Give it its old settings back", "What it sends then no longer goes through Rogue.", func(m *Model) tea.Cmd {
			m.busy = "Giving " + x.Name + " its settings back…"
			return task(m, func(ctx context.Context) (string, error) { return m.app.RestoreServer(ctx, x.ID) }, func(m *Model, note string, err error) tea.Cmd {
				if m.busy = ""; err != nil {
					delete(m.askedOld, x.ID)
					return m.problem(err)
				}
				return tea.Batch(m.say(note+"."), next(m))
			})
		}},
		{"I’ll set it myself, don’t ask again", "Rogue forgets the old settings. Change them in the program.", func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return m.app.KeepServer(x.ID) }, next)
		}},
	}})
	return nil
}

func (s *serverList) keys(m *Model, open bool) []hint {
	if len(s.list) == 0 {
		return []hint{{"n", "add server"}}
	}
	if open {
		return []hint{{"space", "on or off"}, {"l", "change label"}, {"enter", "what it says"}, {"↑↓", "choose"}, {"t", "test"}}
	}
	keys := []hint{{"enter", "its tools"}, {"n", "add server"}, {"t", "test"}, {"x", "remove"}}
	if x := s.list[s.at]; m.work != nil {
		does := "use here"
		if _, on := m.serverUse(x.ID); on {
			does = "stop using here"
		}
		keys = append([]hint{{"u", does}}, keys...)
	}
	if s.isLeft(s.list[s.at].ID) {
		keys = append([]hint{{"r", "old settings"}}, keys...)
	}
	return keys
}

// serverMark says in a word how a server is doing here.
func serverMark(l look, u app.ServerUse, on bool) span {
	switch {
	case !on:
		return span{"off here", l.dim}
	case u.Connected && u.ReadOnly != "":
		return span{"● only reading", l.attention}
	case u.Connected:
		return span{"● connected", l.good}
	case u.Problem != "":
		return span{"○ not connected", l.attention}
	}
	return span{"○ connects when needed", l.dim}
}

func (s *serverList) draw(m *Model, open bool, w, h int) []string {
	l := m.look
	out := append([]string{""}, wrap("Other security tools the agent can use. New workspaces start with every server off.", w, l.dim)...)
	out = append(out, "")
	if !s.loaded {
		return append(out, l.dim.Render(" Reading the list…"))
	}
	if len(s.list) == 0 {
		out = append(out, l.bold.Render("No servers yet"))
		return append(out, wrap("Rogue works without them. Press n to connect Burp Suite, Ghidra or another MCP server.", w, l.dim)...)
	}
	room := max(1, (h-len(out)-1)/2)
	s.top = window(s.top, s.at, len(s.list), room)
	for i := s.top; i < min(len(s.list), s.top+room); i++ {
		x := s.list[i]
		var right []span
		if u, on := m.serverUse(x.ID); m.work != nil {
			right = []span{serverMark(l, u, on)}
		}
		help := "on in " + plural(s.users[x.ID], "workspace", "workspaces")
		if s.isLeft(x.ID) {
			help = "has no connection. Press r"
		}
		if i == s.at && open && m.w >= twoPanes { // the other side has the keys
			out = append(out, ends(w, nil, []span{{" › ", l.key}, {x.Name, l.plain}}, append(right, span{" ", l.dim})), l.under(w, false, help))
			continue
		}
		out = append(out, l.row(w, i == s.at, []span{{x.Name, l.plain}}, right), l.under(w, i == s.at, help))
	}
	return out
}

// serverRules are the rules nobody can switch off.
func serverRules(s app.Server) []string {
	if s.UsesProxy() {
		return []string{"The proxy is set and checked once, when it connects.", "Assist asks before anything active.", "Everything it sends goes through Rogue’s firewall and VPN."}
	}
	return []string{"If a tool may reach a target, Assist asks each time.", "Autonomous leaves those steps out, and lists them."}
}

func traffic(l look, covered bool) span {
	if covered {
		return span{"through Rogue’s firewall", l.good}
	}
	return span{"outside Rogue’s firewall", l.attention}
}

func (s *serverList) drawOne(m *Model, open bool, w, h int) []string {
	l := m.look
	if len(s.list) == 0 {
		return nil
	}
	x := s.list[s.at]
	u, on := m.serverUse(x.ID)
	out := []string{"", paint(w, nil, span{x.Name, l.bold}), paint(w, nil, span{app.ServerPlace(x), l.dim}), l.fact(w, "Traffic", traffic(l, x.UsesProxy()))}
	add := func(rows ...string) { out = append(out, rows...) }
	if on {
		add(serverTrouble(m, u, w)...)
		if n := len(m.work.snap.ProxyBlocked); n > 0 && u.Covered {
			add(l.fact(w, "Refused", span{few(m.work.snap.ProxyBlocked), l.plain}))
		}
	}
	add("", l.dim.Render("What each tool may do"))
	var rules []string
	for _, r := range serverRules(x) {
		rules = append(rules, wrap(r, w, l.dim)...)
	}
	room := h - len(out)
	if room-len(rules)-2 < 8 { // the tools matter more
		rules = nil
	} else {
		room -= len(rules) + 2
	}
	add(s.tools.draw(m, x, w, room, open)...)
	if rules != nil {
		add("", l.bold.Render("Always applies"))
		add(rules...)
	}
	return out
}

// serverTrouble says what is wrong with a server that is on.
func serverTrouble(m *Model, u app.ServerUse, w int) (out []string) {
	l, p := m.look, m.work.snap.Proxy
	say := func(s string) { out = append(out, wrap("! "+sentence(s), w, l.attention)...) }
	switch {
	case u.Problem != "":
		say(u.Problem)
	case u.ReadOnly != "":
		say(u.ReadOnly)
	case u.Covered && p.On && !p.Up:
		say(strings.TrimSuffix("nothing it sends gets through just now. "+sentence(p.Problem), " "))
	}
	if u.Unread {
		say("it hides the password of the proxy, so Rogue cannot check that part. If requests fail, connect again")
	}
	return out
}

// drawServers is the middle while the servers of the workspace are chosen.
func (w *work) drawServers(m *Model, width int) []string {
	l := m.look
	out := []string{l.bold.Render("MCP servers"), ""}
	for _, u := range w.snap.Servers {
		out = append(out, ends(width, nil, []span{{u.Name, l.plain}}, []span{serverMark(l, u, true)}), l.fact(width, "Traffic", traffic(l, u.Covered)))
		out = append(append(out, serverTrouble(m, u, width)...), "")
	}
	if len(w.snap.ProxyBlocked) > 0 {
		out = append(out, l.dim.Render("Refused by Rogue’s firewall"))
		for i, b := range w.snap.ProxyBlocked {
			if i == 6 {
				break
			}
			out = append(out, paint(width, nil, span{b, l.plain}))
		}
		out = append(out, "")
	}
	return append(out, l.dim.Render("Enter opens their settings."))
}
