package ui

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// runMenu chooses an action, shows the exact command and what it reaches, and
// starts it once every question is answered.
type runMenu struct {
	title, about string
	actions      []app.Action
	at           int
	own          *field // the operator writes the command
	check        *app.Check
	err          string
	asked        int  // the newest check. Older answers are ignored
	scroll, page int  // of what is shown about the command
	more         bool // some of it was not shown yet
	since        time.Time
	instead      int64 // the agent's step that this replaces
}

func (w *work) runMenu(m *Model) tea.Cmd {
	t, p, _ := w.about()
	if t.Name == "" {
		return m.say("Choose a target first.")
	}
	if t.State == app.Excluded {
		return m.tell(t.Name+" is excluded, so nothing may touch it. Exclusions apply to you as well.", true)
	}
	return m.beforeRun(func(m *Model) tea.Cmd { return m.runOn(t, p, "", nil) })
}

// runOn opens the menu, at one kind of action if it is given.
func (m *Model) runOn(t app.Target, p app.Port, kind string, fields map[string]string) tea.Cmd {
	ws := m.work.ws
	return task(m, func(ctx context.Context) ([]app.Action, error) { return ws.Actions(ctx, t, p) }, func(m *Model, list []app.Action, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		r := &runMenu{title: "Run on " + t.Name, actions: list, since: m.opts.Now()}
		if p.Number != 0 {
			r.title = "Run on " + app.Where(p)
			r.about = strings.TrimSpace(p.Service() + " " + p.Product)
		}
		if i := slices.IndexFunc(list, func(a app.Action) bool { return a.Kind == kind }); i >= 0 {
			r.at, list[i].Fields = i, maps.Clone(fields)
		}
		m.push(r)
		return r.look(m)
	})
}

// runCommand opens the menu with a command to check.
func (m *Model) runCommand(command string) tea.Cmd {
	return m.beforeRun(func(m *Model) tea.Cmd {
		r := &runMenu{title: "Run a command", actions: []app.Action{{Kind: app.OwnCommand, Title: "Write my own command"}}, own: newField(m.look, command, "nmap -sV 10.0.0.5"), since: m.opts.Now()}
		m.push(r)
		if command == "" {
			return nil
		}
		return r.look(m)
	})
}

func (m *Model) beforeRun(next func(*Model) tea.Cmd) tea.Cmd {
	return m.withPermission(func(m *Model) tea.Cmd { return m.withVPN(next) })
}

// withPermission asks, once for each workspace, whether tools may run without
// the gateway.
func (m *Model) withPermission(next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	if w.ws.Host().Remote {
		return m.agreeHost(next)
	}
	if w.snap.NoGateway {
		return next(m)
	}
	_, why := w.ws.Gateway()
	return m.ask(question{
		title: "Run tools in this workspace without the gateway?",
		help:  "The gateway that blocks everything outside your scope is not running: " + why + ". Without it Rogue only checks commands before they run, and it can misread one.",
		yes:   "Yes, run them", no: "No",
		then: func(m *Model) tea.Cmd {
			return m.change(w.ws.AllowWithoutGateway, func(m *Model) tea.Cmd {
				w.snap.NoGateway = true
				return next(m)
			})
		},
	})
}

// agreeHost asks, once for each workspace, whether its tools may run on a remote
// host.
func (m *Model) agreeHost(next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	return task(m, w.ws.HostQuestion, func(m *Model, text string, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if text == "" {
			return next(m)
		}
		return m.ask(question{title: "Run the tools of this workspace on " + w.ws.Host().Name + "?", help: text, yes: "Yes, run them there", no: "No",
			then: func(m *Model) tea.Cmd { return do(m, w.ws.AgreeHost, next) }})
	})
}

func (r *runMenu) typing() bool { return r.own != nil }
func (r *runMenu) width() int   { return 92 }

// look checks the chosen action. Nothing runs.
func (r *runMenu) look(m *Model) tea.Cmd {
	r.check, r.err, r.scroll, r.more = nil, "", 0, false
	r.asked++
	mine, a, command := r.asked, r.actions[r.at], ""
	fields := maps.Clone(a.Fields) // options may change them meanwhile
	if r.own != nil {
		command = r.own.value()
	} else if a.Kind == app.OwnCommand {
		return nil
	}
	if a.Unavailable != "" {
		return nil
	}
	ws := m.work.ws
	return task(m, func(ctx context.Context) (app.Check, error) { return ws.Check(ctx, a.Kind, fields, command) }, func(_ *Model, c app.Check, err error) tea.Cmd {
		if mine != r.asked {
			return nil
		}
		if err != nil {
			r.err = sentence(err.Error())
			return nil
		}
		r.check = &c
		return nil
	})
}

func (r *runMenu) paste(_ *Model, s string) tea.Cmd {
	r.own.paste(s)
	r.asked++
	r.check, r.err = nil, ""
	return nil
}

func (r *runMenu) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "pgdown":
		r.scroll += max(1, r.page-1)
		return nil
	case "pgup":
		r.scroll = max(0, r.scroll-max(1, r.page-1))
		return nil
	}
	if r.own != nil {
		switch k.String() {
		case "esc":
			if len(r.actions) == 1 {
				m.pop()
				return nil
			}
			r.own = nil
			return r.look(m)
		case "enter":
			if r.check == nil {
				return r.look(m)
			}
			return r.run(m)
		case "ctrl+o":
			return r.scopeKey(m)
		}
		before := r.own.in.Value()
		if r.own.key(k); r.own.in.Value() != before {
			r.asked++ // what was checked is no longer what is written
			r.check, r.err = nil, ""
		}
		return nil
	}
	if at, ok := move(k, r.at, len(r.actions)); ok {
		if at == r.at {
			return nil
		}
		r.at = at
		return r.look(m)
	}
	a := r.actions[r.at]
	switch k.String() {
	case "esc":
		m.pop()
	case "e":
		if r.check != nil {
			r.own = newField(m.look, r.check.Command, "")
			r.at = len(r.actions) - 1
			return r.look(m)
		}
	case "o":
		return r.options(m, a, 0)
	case "s":
		return r.scopeKey(m)
	case "enter":
		if tooEarly(m, r.since) {
			return nil
		}
		if a.Kind == app.OwnCommand {
			r.own = newField(m.look, "", "nmap -sV 10.0.0.5")
			return nil
		}
		return r.run(m)
	}
	return nil
}

// options asks for each field of an action that has a default.
func (r *runMenu) options(m *Model, a app.Action, i int) tea.Cmd {
	list := app.Options(a.Kind)
	if i >= len(list) {
		if i == 0 {
			return nil
		}
		return r.look(m)
	}
	f := list[i]
	value := a.Fields[f.Name]
	if value == "" {
		value = f.Default
	}
	help := "Most: " + itoa(f.Most)
	if len(f.Choices) > 0 {
		help = "One of: " + strings.Join(f.Choices, ", ")
	} else if f.Most == 0 {
		help = ""
	}
	p := &prompt{title: f.Label, help: help, does: "next", field: newField(m.look, value, f.Default)}
	p.use = func(m *Model, s string) tea.Cmd {
		a.Fields[f.Name] = s
		m.pop()
		return r.options(m, a, i+1)
	}
	m.push(p)
	return nil
}

// scopeKey adds a host that is not in the scope, or opens the editor.
func (r *runMenu) scopeKey(m *Model) tea.Cmd {
	c, w := r.check, m.work
	if c == nil {
		return nil
	}
	if c.Answer == app.Refused {
		m.popups = nil
		m.screen = &scopeEditor{}
		return nil
	}
	if c.Answer != app.TypeHost || len(c.Names) != 1 {
		return nil
	}
	name := c.Names[0]
	return m.ask(question{title: "Add " + name + " to your scope?", help: "Only if your permission covers it. This saves a new version of the scope.", yes: "Add it", no: "No",
		then: func(m *Model) tea.Cmd {
			return m.change(func(ctx context.Context) error { _, _, err := w.ws.AddToScope(ctx, name); return err }, r.look)
		}})
}

// run asks what is left to ask, then starts exactly what was shown.
func (r *runMenu) run(m *Model) tea.Cmd {
	c := r.check
	if c == nil {
		return nil
	}
	if r.more {
		r.scroll += max(1, r.page-1)
		return nil
	}
	if c.Answer == app.Refused {
		if c.Instead == nil {
			return nil
		}
		r.actions[r.at].Fields = c.Instead
		return r.look(m) // it is checked and shown before it can run
	}
	a := r.actions[r.at]
	title := strings.ToLower(a.Title)
	if r.own != nil {
		a.Kind, title = app.OwnCommand, "your own command"
	}
	return m.firstTime(a.Kind, title, func(m *Model) tea.Cmd {
		if c.Passwords > 0 {
			return r.keepPassword(m, *c)
		}
		return r.questions(m, *c)
	})
}

func (r *runMenu) questions(m *Model, c app.Check) tea.Cmd {
	return m.askThrough(c, true, func(m *Model, typed string, agreed bool) tea.Cmd { return r.start(m, c, typed, agreed) })
}

// askThrough asks everything that needs its own answer, then goes on. Unsure adds
// the question about what is unclear, if nobody was asked that yet.
func (m *Model) askThrough(c app.Check, unsure bool, run func(m *Model, typed string, agreed bool) tea.Cmd) tea.Cmd {
	var ask []question
	if unsure && c.Answer == app.AskFirst && (len(c.Reasons) > 0 || c.Confirm == "") {
		ask = append(ask, question{title: "Rogue is not sure what this reaches. Run it anyway?", help: strings.Join(c.Reasons, ". "), yes: "Run it", no: "No"})
	}
	if c.Confirm != "" {
		ask = append(ask, question{title: c.Confirm, help: "Too many wrong passwords can lock people out of their accounts.", yes: "Yes, the client allows it", no: "No"})
	}
	var step func(*Model, int) tea.Cmd
	step = func(m *Model, i int) tea.Cmd {
		if i < len(ask) {
			q := ask[i]
			q.then = func(m *Model) tea.Cmd { return step(m, i+1) }
			return m.ask(q)
		}
		if c.Answer != app.TypeHost {
			return run(m, "", len(ask) > 0)
		}
		names := strings.Join(c.Names, " ")
		p := &prompt{title: "This is outside your scope. Type " + codes(names) + " to run it once.", help: c.Reason, does: "run once", field: newField(m.look, "", "")}
		p.use = func(m *Model, s string) tea.Cmd {
			if s != names {
				p.err = "That is not the same. Nothing was run."
				return nil
			}
			m.pop()
			return run(m, s, len(ask) > 0)
		}
		m.push(p)
		return nil
	}
	return step(m, 0)
}

func (r *runMenu) keepPassword(m *Model, c app.Check) tea.Cmd {
	w := m.work
	p := &prompt{title: "This command has a password in it. Name it to keep it in your keychain.", help: "Or leave this empty to run it as it is. Every saved copy then says [hidden].", does: "go on", field: newField(m.look, "", "web-admin")}
	p.use = func(m *Model, name string) tea.Cmd {
		if name == "" {
			m.pop()
			return r.questions(m, c)
		}
		return task(m, func(ctx context.Context) (string, error) { return w.ws.KeepPassword(ctx, c, name) }, func(m *Model, command string, err error) tea.Cmd {
			if err != nil {
				p.err = sentence(err.Error())
				return nil
			}
			m.pop()
			if r.own == nil {
				r.own, r.at = newField(m.look, "", ""), len(r.actions)-1
			}
			r.own.set(command)
			return r.look(m) // the new command is shown before it runs
		})
	}
	m.push(p)
	return nil
}

func (r *runMenu) start(m *Model, c app.Check, typed string, agreed bool) tea.Cmd {
	w := m.work
	begin := func(m *Model) tea.Cmd {
		return task(m, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, w.ws.Start(ctx, c.InsteadOf(r.instead), typed, agreed)
		}, func(m *Model, _ struct{}, err error) tea.Cmd {
			var changed *app.Changed
			if errors.As(err, &changed) {
				r.check = &changed.Now
				return m.problem(changed)
			}
			if err != nil {
				return m.problem(err)
			}
			for i, p := range m.popups {
				if p == r {
					m.popups = m.popups[:i]
					break
				}
			}
			return w.reload(m)
		})
	}
	if w.ws.Ready() {
		return begin(m)
	}
	return m.prepare("Nothing was run. ", begin)
}

// prepare starts the part that runs tools, with the terminal free for ssh and
// sudo.
func (m *Model) prepare(failed string, next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	return m.exec(&handover{say: w.ws.ExplainStart, run: func() error { return w.ws.Prepare(w.ctx) }}, func(err error) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			if err != nil {
				return m.tell(failed+sentence(err.Error()), true)
			}
			return next(m)
		})
	})
}

func (r *runMenu) draw(m *Model, w int) []string {
	l := m.look
	out := []string{ends(w, nil, []span{{r.title, l.bold}}, []span{{r.about, l.dim}}), ""}
	if r.own != nil {
		out = append(out, r.own.box(l, w, true)...)
	} else {
		room := max(3, m.h-24)
		if m.h < 26 {
			room = 1
		}
		first := window(0, r.at, len(r.actions), room)
		for i := first; i < min(len(r.actions), first+room); i++ {
			a := r.actions[i]
			st := l.plain
			if a.Unavailable != "" {
				st = l.dim
			}
			out = append(out, l.row(w, i == r.at, []span{{a.Title, st}}, []span{{a.Risk, l.dim}}))
			if i == r.at && room > 1 {
				out = append(out, l.under(w, true, a.Help))
			}
		}
		if len(r.actions) > room {
			out = append(out, l.dim.Render("   "+itoa(r.at+1)+" of "+itoa(len(r.actions))))
		}
	}
	out = append(out, l.rule(w))
	left := []hint{{"enter", "run"}, {"e", "edit command"}, {"o", "options"}, {"↑↓", "choose"}}
	if r.own != nil {
		left = []hint{{"enter", "run"}}
		if r.check == nil {
			left[0].does = "check"
		}
	}
	a := r.actions[r.at]
	c := r.check
	switch {
	case a.Unavailable != "":
		out = append(out, wrap("Not available: "+a.Unavailable+".", w, l.attention)...)
		left = []hint{{"↑↓", "choose"}}
	case r.err != "":
		out = append(out, wrap(r.err, w, l.danger)...)
	case c == nil && a.Kind == app.OwnCommand:
		out = append(out, wrap("Rogue shows what your command reaches before anything runs.", w, l.dim)...)
		if r.own == nil {
			left = []hint{{"enter", "write it"}, {"↑↓", "choose"}}
		}
	case c == nil:
		out = append(out, l.dim.Render("Checking…"))
	default:
		out = append(out, r.drawCheck(m, *c, w, m.h-4-len(out)-3)...)
		scopeKey := "s"
		if r.own != nil {
			scopeKey = "^O"
		}
		switch {
		case c.Answer == app.Refused:
			left = append(left, hint{scopeKey, "open scope"})
			if c.Instead != nil {
				left[0].does = "show this instead"
			} else if !r.more {
				left = left[1:]
			}
		case c.Answer == app.TypeHost && len(c.Names) == 1:
			left = append(left, hint{scopeKey, "add to scope"})
		}
	}
	if r.more && r.check != nil {
		left = append([]hint{{"enter", "read on"}}, left[1:]...)
	}
	return append(out, l.rule(w), l.hints(w, left, []hint{{"esc", "close"}}))
}

// drawCheck shows the command and everything Rogue knows about it. If it does not
// fit, it scrolls, and Enter shows the rest before it runs anything.
func (r *runMenu) drawCheck(m *Model, c app.Check, w, room int) []string {
	l := m.look
	out := append(wrapCommand(c.Command, w, l.bold), "")
	add := func(rows ...string) { out = append(out, rows...) }
	if c.Answer == app.Refused {
		add(wrap("Blocked: "+c.Reason+". Nothing was sent.", w, l.danger)...)
		if c.Instead != nil {
			add("", l.bold.Render("Run this instead"))
			add(wrapCommand(c.Safer, w, l.plain)...)
			add(l.dim.Render("The same scan without the excluded part"), "")
		} else {
			if !m.work.learns() {
				add(wrap("Exclusions apply to you as well as the agent.", w, l.dim)...)
			}
		}
		if outside := slices.ContainsFunc(c.Reaches, func(x app.Reach) bool { return !x.InScope }); outside && m.work.learns() {
			add(wrap("Why this matters: you may only test what somebody with the right to decide has allowed, and never what is excluded. Testing anything else can be a crime, even by mistake. Read the address again. If your permission does cover it, change your scope first.", w, l.plain)...)
		}
	} else {
		for _, s := range c.Reasons {
			add(wrap("! "+sentence(s), w, l.attention)...)
		}
	}
	for i, x := range c.Reaches {
		label, st := "", l.good
		if !x.InScope {
			st = l.attention
		}
		if i == 0 {
			label = "Reaches"
		}
		add(l.fact(w, label, span{x.Name + " ", l.plain}, span{x.Verdict, st}))
	}
	if len(c.Reaches) == 0 {
		add(l.fact(w, "Reaches", span{"nothing that Rogue can see", l.attention}))
	}
	add(l.fact(w, "Runs on", span{m.work.ws.Host().Name + ", ", l.plain}, m.firewall()))
	limit := "stopped after " + clock(c.Limit)
	if c.Estimate > 0 {
		limit = "about " + clock(c.Estimate) + ", " + limit
	}
	add(l.fact(w, "Time", span{limit, l.plain}))
	if host := m.work.ws.Host(); host.Remote {
		if _, most, forever := m.work.ws.Leaving(); !forever && c.Limit > most {
			add(wrap("Without Rogue it goes on for at most "+long(most)+". To stop it from another computer:", w, l.dim)...)
			add(wrapCommand(host.Stop, w, l.dim)...)
		}
	}
	if len(c.NotTested) > 0 {
		add(l.fact(w, "Not tested", span{few(c.NotTested), l.plain}))
	}
	for _, s := range c.Warnings {
		add(wrap(sentence(s), w, l.dim)...)
	}
	if r.more = false; len(out) <= room {
		r.scroll, r.page = 0, room
		return out
	}
	r.page = max(1, room-1)
	r.scroll = min(r.scroll, len(out)-r.page)
	r.more = r.scroll+r.page < len(out)
	where := l.attention.Render("lines " + itoa(r.scroll+1) + "–" + itoa(r.scroll+r.page) + " of " + itoa(len(out)) + ", pgup and pgdn scroll")
	return append(slices.Clone(out[r.scroll:r.scroll+r.page]), where)
}
