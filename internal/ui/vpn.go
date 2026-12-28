package ui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// vpnScreen shows the VPN of the workspace and what was removed from its file.
type vpnScreen struct {
	log bool
	at  int
	top int
}

func (m *Model) openVPN() tea.Cmd {
	if m.work.snap.VPN == nil {
		return m.addVPN()
	}
	m.screen = &vpnScreen{}
	return nil
}

func (s *vpnScreen) typing() bool { return false }

// The lines under "Safety" that can be changed.
const (
	ifDrops = iota
	onOpen
	whoAnswers
	vpnChoices
)

func (s *vpnScreen) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	w := m.work
	v, st := w.snap.VPN, w.ws.VPNNow()
	switch key := k.String(); key {
	case "esc":
		m.screen = w
		return nil
	case "tab", "shift+tab":
		s.log, s.top = !s.log, 0
		return nil
	case "c", "r", "d":
		if v == nil {
			return nil
		}
		connected := st.Up || st.Trying
		if key == "c" && connected {
			return m.say("It is " + st.State + " already.")
		}
		if !connected {
			if key == "d" {
				return m.say("It is not connected.")
			}
			return m.connectVPN(nil)
		}
		next := func(m *Model) tea.Cmd { return m.say("The VPN is off. Nothing starts until it is up again.") }
		if key == "r" {
			next = func(m *Model) tea.Cmd { return m.connectVPN(nil) }
		} else if v.Lifted {
			next = func(m *Model) tea.Cmd { return m.say("The VPN is off. Tools use the normal network.") }
		}
		stop := func(m *Model) tea.Cmd { return m.change(w.ws.DisconnectVPN, next) }
		if !w.running() {
			return stop(m)
		}
		return m.ask(question{title: "Disconnect the VPN while tools are running?", help: "They are stopped. What arrived so far is kept and marked incomplete.", yes: "Disconnect", no: "Keep it", then: stop})
	case "o":
		return m.addVPN()
	case "x":
		return m.ask(question{title: "Remove the VPN from this workspace?", help: "Rogue forgets the file, its keys and your login. Tools then use the normal network of the tools host.", yes: "Remove", no: "Keep",
			then: func(m *Model) tea.Cmd {
				return m.change(w.ws.RemoveVPN, func(m *Model) tea.Cmd { m.screen = w; return m.say("The VPN is removed.") })
			}})
	}
	if s.log {
		s.top = max(0, scrollBy(k, s.top))
		return nil
	}
	if at, ok := move(k, s.at, vpnChoices); ok {
		s.at = at
	} else if k.String() == "enter" && v != nil {
		return s.change(m, *v, st)
	}
	return nil
}

func (s *vpnScreen) change(m *Model, v app.VPN, st app.VPNState) tea.Cmd {
	ws := m.work.ws
	switch s.at {
	case onOpen:
		return m.change(func(ctx context.Context) error { return ws.VPNByHand(ctx, !v.ByHand) }, nil)
	case ifDrops:
		if v.Lifted {
			return m.change(func(ctx context.Context) error { return ws.LiftVPN(ctx, false) }, func(m *Model) tea.Cmd { return m.say("From now on nothing runs without the VPN.") })
		}
		return m.ask(question{title: "Let tools run without the VPN?", help: "They then use the normal network of the tools host whenever the VPN is not up. The same addresses may belong to somebody else there. The case keeps a record of this.",
			yes: "Let them", no: "Keep holding", then: func(m *Model) tea.Cmd {
				return m.change(func(ctx context.Context) error { return ws.LiftVPN(ctx, true) }, nil)
			}})
	}
	use := func(names []string) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd {
			return m.change(func(ctx context.Context) error { return ws.VPNNames(ctx, names) }, func(m *Model) tea.Cmd {
				if st.Up || st.Trying {
					return m.say("Saved. It counts from the next connection: press r.")
				}
				return m.say("Saved.")
			})
		}
	}
	if len(v.Names) > 0 {
		return use(nil)(m)
	}
	if len(st.Offered) == 0 {
		return m.say("Neither the file nor the server named a name server. Connect first.")
	}
	return m.ask(question{title: "Look names up at " + strings.Join(st.Offered, ", ") + ", through the VPN?", help: "The other side offers this. Names of tools and of Rogue’s own checks for this workspace then go there, and to nobody else.",
		yes: "Yes", no: "No", then: use(st.Offered)})
}

func (s *vpnScreen) draw(m *Model, w, h int) []string {
	l := m.look
	at := 0
	if s.log {
		at = 1
	}
	rows := append(m.work.header(m, w), l.tabs(w, "VPN", []string{"Status", "Log"}, at, "for this workspace only")...)
	body := h - len(rows) - 2
	v, st := m.work.snap.VPN, m.work.ws.VPNNow()
	keys := []hint{{"c", "connect"}}
	if st.Up || st.Trying {
		keys = []hint{{"d", "disconnect"}, {"r", "reconnect"}}
	}
	keys = append(keys, hint{"o", "use another file"}, hint{"x", "remove"}, hint{"enter", "change"})
	switch {
	case v == nil:
		rows = append(rows, block([]string{"", l.dim.Render("  This workspace has no VPN.")}, w, body)...)
	case s.log:
		rows = append(rows, inset(block(s.drawLog(l, st, w-4, body), w-4, body), 2)...)
	default:
		rows = append(rows, l.split(w, body, w*2/5, false, func(w, h int) []string { return s.drawStatus(m, *v, st, w, h) }, func(w, _ int) []string { return drawVPNFile(l, *v, w) })...)
	}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (s *vpnScreen) drawLog(l look, st app.VPNState, w, h int) []string {
	if len(st.Log) == 0 {
		return []string{"", l.dim.Render("Nothing yet. Here is what the VPN program says once it runs.")}
	}
	var out []string
	for _, line := range st.Log {
		out = append(out, wrap(line, w, l.plain)...)
	}
	s.top = max(0, min(s.top, len(out)-h))
	return out[s.top:]
}

// vpnMark is the state in one word, with a mark that does not need colour.
func (l look) vpnMark(st app.VPNState) span {
	switch {
	case st.Up:
		return span{"● " + st.State, l.good}
	case st.Trying:
		return span{"◌ " + st.State, l.attention}
	}
	return span{"× " + st.State, l.attention}
}

func (s *vpnScreen) drawStatus(m *Model, v app.VPN, st app.VPNState, w, h int) []string {
	l := m.look
	out := []string{"", l.bold.Render(cut(app.Escape(v.File), w, "…")), l.dim.Render(cut(v.Kind+", runs on "+app.Escape(m.work.ws.Host().Name), w, "…")), ""}
	add := func(rows ...string) { out = append(out, rows...) }
	add(l.fact(w, "State", l.vpnMark(st)))
	if st.Up && !st.Since.IsZero() {
		add(l.fact(w, "Up for", span{clock(m.opts.Now().Sub(st.Since)), l.plain}))
	}
	if st.Reason != "" && !st.Up {
		add(wrap(sentence(st.Reason), w, l.attention)...)
	}
	if st.Address != "" {
		add(l.fact(w, "Your address", span{st.Address, l.plain}))
	}
	if len(st.Reaches) > 0 {
		add(l.fact(w, "Reaches", span{few(st.Reaches), l.plain}))
	}
	if h >= 16 {
		add("")
		add(wrap("Being reachable doesn’t put something in scope.", w, l.dim)...)
		add("", l.bold.Render("Safety"))
	}
	drops, dropsHelp := "hold everything", "Nothing goes out over the normal network"
	if v.Lifted {
		drops, dropsHelp = "go on without it", "Tools use the normal network then"
	}
	opens := "on"
	if v.ByHand {
		opens = "off"
	}
	names, namesHelp := "as without a VPN", "The tools host’s own name servers see them"
	if len(v.Names) > 0 {
		names, namesHelp = few(v.Names), "Through the VPN, and nowhere else"
	}
	for i, x := range [][3]string{{"If the VPN drops", drops, dropsHelp}, {"Connect when I open this workspace", opens, ""}, {"Names are looked up", names, namesHelp}} {
		style := l.dim
		if i == ifDrops && v.Lifted {
			style = l.attention
		}
		add(l.row(w, i == s.at, []span{{x[0], l.plain}}, []span{{x[1], style}}))
		if x[2] != "" && h >= 22 {
			add(l.under(w, i == s.at, x[2]))
		}
	}
	if h >= 22 {
		add("", l.dim.Render(cut("   After a drop, Rogue tries again for 10 minutes and then asks you.", w, "…")))
	}
	return out
}

func drawVPNFile(l look, v app.VPN, w int) []string {
	out := []string{"", l.bold.Render("About this file")}
	add := func(rows ...string) { out = append(out, rows...) }
	add(l.fact(w, "Connects to", span{few(v.Servers), l.plain}))
	if n := len(v.Removed); n > 0 {
		add(wrap("Rogue left out "+plural(n, "line", "lines")+" that could run programs or change the tools host:", w, l.plain)...)
		add(wrap(strings.Join(v.Removed, ", "), w, l.dim)...)
	} else {
		add(wrap("Nothing had to be left out.", w, l.plain)...)
	}
	add("", l.bold.Render("Sign-in"))
	switch {
	case !v.NeedsLogin:
		add(wrap("This file doesn’t need a password.", w, l.plain)...)
	case v.Asks:
		add(wrap("It needs a user name and password. Rogue asks when it connects.", w, l.attention)...)
	default:
		add(wrap("Signs in as "+v.Login+". The password is in your keychain.", w, l.plain)...)
	}
	add("", l.bold.Render("Only for this workspace"))
	return append(out, wrap("Other workspaces can use their own VPN at the same time. Clients’ networks never mix.", w, l.plain)...)
}

func (*vpnScreen) explain(*Model) explanation {
	return explanation{title: "VPN", kind: "case", text: "A VPN joins this workspace to a client’s network or a lab. Its other end is behind Rogue’s firewall, so your scope still holds.",
		matters: "If it drops, the same addresses may belong to somebody else on the normal network", next: "Press c to connect. What it reaches is information only: add targets in Scope."}
}

// vpnStatus is the VPN in the header.
func (m *Model) vpnStatus() (s span, problem, has bool) {
	if m.work == nil || m.work.snap.VPN == nil {
		return span{}, false, false
	}
	st := m.work.ws.VPNNow()
	switch {
	case st.Up:
		return span{strings.TrimSpace("VPN " + st.Address), m.look.good}, false, true
	case m.work.snap.VPN.Lifted:
		return span{"VPN not used", m.look.attention}, false, true
	}
	return span{"VPN " + st.State, m.look.attention}, true, true
}

// withVPN offers to connect the VPN before something is run.
func (m *Model) withVPN(next func(*Model) tea.Cmd) tea.Cmd {
	w, before := m.work, m.screen
	if st := w.ws.VPNNow(); w.snap.VPN == nil || !st.Holds || st.Trying {
		return next(m)
	}
	m.push(&menu{title: "The VPN of this workspace is not connected", since: m.opts.Now(), items: []menuItem{
		{"Connect it, then go on", "Nothing here runs without it", func(m *Model) tea.Cmd {
			return m.connectVPN(func(m *Model) tea.Cmd {
				if m.screen != before || m.top() != nil {
					return nil // they went on with something else
				}
				return next(m)
			})
		}},
		{"Go on without connecting", "What you start waits until the VPN is up", next},
	}})
	return nil
}

// connectVPN asks for what is missing and connects. The screen stays free.
func (m *Model) connectVPN(next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	connect := func(m *Model) tea.Cmd {
		return tea.Batch(m.say("Connecting the VPN…"), task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, w.ws.ConnectVPN(ctx) }, func(m *Model, _ struct{}, err error) tea.Cmd {
			switch {
			case app.NeedsVPNLogin(err):
				return tea.Batch(w.reload(m), m.askVPNLogin("The server did not accept that user name or password.", func(m *Model) tea.Cmd { return m.connectVPN(next) }))
			case err != nil:
				return m.problem(err)
			case next == nil:
				return m.say("The VPN is connected.")
			}
			return next(m)
		}))
	}
	return m.withPermission(func(m *Model) tea.Cmd {
		if w.snap.VPN != nil && w.snap.VPN.Asks {
			return m.askVPNLogin("", func(m *Model) tea.Cmd { return m.connectVPN(next) })
		}
		if w.ws.Ready() {
			return connect(m)
		}
		return m.prepare("The VPN is not connected. ", connect)
	})
}

// askVPNLogin asks for the user name, then for the password.
func (m *Model) askVPNLogin(why string, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	name := &prompt{title: "What is your user name for the VPN?", help: why, does: "next", field: newField(m.look, "", "")}
	name.use = func(m *Model, user string) tea.Cmd {
		if user == "" {
			name.err = "Type the user name the client or lab gave you."
			return nil
		}
		m.pop()
		pass := &prompt{title: "And the password?", help: "It is kept in your keychain only.", does: "connect", field: newField(m.look, "", "").secret()}
		pass.use = func(m *Model, password string) tea.Cmd {
			if password == "" {
				pass.err = "Type the password."
				return nil
			}
			m.pop()
			return do(m, func(ctx context.Context) error { return w.ws.VPNLogin(ctx, user, password) }, func(m *Model) tea.Cmd {
				w.snap.VPN.Asks = false
				return tea.Batch(w.reload(m), next(m))
			})
		}
		m.push(pass)
		return nil
	}
	m.push(name)
	return nil
}

// addVPN asks for a file, or goes on with one that was not finished.
func (m *Model) addVPN() tea.Cmd {
	w := m.work
	if on, why := w.ws.Gateway(); !on {
		return m.tell("A VPN runs inside the firewall, which is not running: "+why+". Choose a Linux machine in Tools hosts.", true)
	}
	return task(m, func(context.Context) (app.VPNDraft, error) { return w.ws.VPNDraft() }, func(m *Model, d app.VPNDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if d.File == "" {
			return m.askVPNFile()
		}
		m.push(&menu{title: "You started to add a VPN: " + d.File, since: m.opts.Now(), items: []menuItem{
			{"Finish it", "It opens at the same question", func(m *Model) tea.Cmd { return m.readVPN(d, nil) }},
			{"Use another file", "The answers so far are dropped", func(m *Model) tea.Cmd { return m.askVPNFile() }},
		}})
		return nil
	})
}

func (m *Model) askVPNFile() tea.Cmd {
	p := &prompt{title: "Where is the VPN file?", help: "Type its path, or drop the file on this window. OpenVPN and WireGuard work.", does: "read it", field: newField(m.look, "", "~/Downloads/training-lab.ovpn").forPath(app.PathToFile), size: 76}
	p.use = func(m *Model, s string) tea.Cmd { return m.readVPN(app.VPNDraft{File: s}, p) }
	m.push(p)
	return nil
}

func (m *Model) readVPN(d app.VPNDraft, from *prompt) tea.Cmd {
	w := m.work
	return task(m, func(context.Context) (*app.VPNFile, error) { return m.app.ReadVPN(d.File, w.ws.Folder()) }, func(m *Model, f *app.VPNFile, err error) tea.Cmd {
		if err != nil && from != nil {
			from.err = sentence(err.Error())
			return nil
		} else if err != nil {
			return m.problem(err)
		}
		if from != nil {
			m.pop()
		}
		m.screen = m.vpnForm(d, f)
		return nil
	})
}

func (m *Model) vpnForm(d app.VPNDraft, file *app.VPNFile) *form {
	w, before, password := m.work, m.screen, ""
	f := &form{steps: []string{"File"}, typed: map[string]string{}, inWork: true, saved: d.Step != ""}
	if len(file.Names) > 0 {
		f.steps = append(f.steps, "Names")
	}
	if file.Login {
		f.steps = append(f.steps, "Sign-in")
	}
	f.steps = append(f.steps, "Review")
	f.save = func(step string) func(context.Context) error {
		c := d
		c.Step = step
		return func(context.Context) error { return w.ws.KeepVPNDraft(c) }
	}
	f.leave = func(m *Model) tea.Cmd { m.screen = before; return nil }
	f.pages = func() []page { return vpnPages(&d, &password, file) }
	f.finish = func(m *Model) tea.Cmd {
		if file.Login && password == "" {
			f.err = "The password is not saved until you finish, so type it once more."
			return nil
		}
		copied, secret := d, password
		return m.change(func(ctx context.Context) error {
			return errors.Join(w.ws.AddVPN(ctx, file, copied.Names, copied.User, secret), w.ws.KeepVPNDraft(app.VPNDraft{}))
		}, func(m *Model) tea.Cmd {
			m.screen = &vpnScreen{}
			return m.say("The VPN is added. Press c to connect it.")
		})
	}
	f.done = func(m *Model) tea.Cmd {
		m.screen = before
		return do(m, func(context.Context) error { return w.ws.KeepVPNDraft(app.VPNDraft{}) }, (*Model).askVPNFile)
	}
	if d.Step == "" || f.index(d.Step) < 0 {
		d.Step, d.Names = "file", file.Names
	}
	f.show(m, d.Step)
	return f
}

func vpnPages(d *app.VPNDraft, password *string, file *app.VPNFile) []page {
	about := file.Kind + " to " + few(file.Servers) + ". "
	tip := ""
	if len(file.Removed) == 0 {
		about += "Nothing had to be left out."
	} else {
		about += "Rogue leaves out " + plural(len(file.Removed), "line", "lines") + " it does not need, or that could run programs on the tools host."
		const most = 8
		show := file.Removed[:min(len(file.Removed), most)]
		tip = "Left out:\n" + strings.Join(show, "\n")
		if more := len(file.Removed) - most; more > 0 {
			tip += "\nand " + itoa(more) + " more"
		}
	}
	pages := []page{{id: "file", step: "File", title: "Use " + file.File + " for this workspace?", help: about, tip: tip,
		choices: []option{{value: "use", label: "Use it"}, {value: "other", label: "Choose another file"}}, chosen: func() string { return "use" },
		pick: func(s string) string {
			if s == "other" {
				return "done"
			}
			return ""
		}}}
	if len(file.Names) > 0 {
		pages = append(pages, page{id: "names", step: "Names", title: "Who should look up names?", help: "The file names " + strings.Join(file.Names, ", ") + " as its name server.",
			choices: []option{
				{value: "vpn", label: strings.Join(file.Names, ", ") + ", through the VPN", help: "Knows the names inside that network. It sees every name you look up in this workspace"},
				{value: "own", label: "The same as without a VPN", help: "Names inside that network may stay unknown"}},
			chosen: func() string {
				if len(d.Names) == 0 {
					return "own"
				}
				return "vpn"
			},
			pick: func(s string) string {
				if d.Names = nil; s == "vpn" {
					d.Names = file.Names
				}
				return ""
			}})
	}
	if file.Login {
		pages = append(pages,
			page{id: "user", step: "Sign-in", title: "What is your user name for the VPN?", help: "The client or lab gave it to you.", get: func() string { return d.User }, set: func(s string) error {
				if s == "" {
					return errors.New("type the user name")
				}
				d.User = s
				return nil
			}},
			page{id: "password", step: "Sign-in", title: "And the password?", help: "It goes to your keychain when you finish, and to the tools host when you connect.", secret: true, get: func() string { return *password }, set: func(s string) error {
				if s == "" {
					return errors.New("type the password")
				}
				*password = s
				return nil
			}})
	}
	note := ""
	if len(file.Same) > 0 {
		note = "The workspace " + strings.Join(file.Same, ", ") + " has the same VPN. Some servers allow one connection at a time."
	}
	return append(pages, page{id: "review", step: "Review", title: "Add this VPN?", help: "Nothing connects yet. From then on, nothing in this workspace runs unless the VPN is up.", tip: note, finish: "Add the VPN",
		review: func() []option {
			out := []option{{value: "file", label: "File", right: file.File}}
			if len(file.Names) > 0 {
				who := "as without a VPN"
				if len(d.Names) > 0 {
					who = strings.Join(d.Names, ", ")
				}
				out = append(out, option{value: "names", label: "Names", right: who})
			}
			if file.Login {
				hidden := "not typed yet"
				if *password != "" {
					hidden = "typed"
				}
				out = append(out, option{value: "user", label: "User name", right: d.User}, option{value: "password", label: "Password", right: hidden})
			}
			return out
		}})
}
