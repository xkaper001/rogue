package ui

import (
	"context"
	"regexp"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const wholeEngagement = "Whole engagement"

// chat is a conversation about one target, or about everything.
type chat struct {
	target string // the one this was opened for
	whole  bool
	field  *field
	up     int // lines scrolled up from the newest
	style  string
}

func (w *work) readChat(m *Model, target string) tea.Cmd {
	if w.chatOf != target {
		w.chatOf, w.chat = target, app.Chat{Target: target}
	}
	w.chats = true
	return task(m, func(ctx context.Context) (app.Chat, error) { return w.ws.Chat(ctx, target) }, func(m *Model, c app.Chat, err error) tea.Cmd {
		if w.chatOf != target {
			return nil
		}
		if err != nil {
			return m.problem(err)
		}
		w.chat = c
		return nil
	})
}

func (m *Model) openChat(target string) tea.Cmd {
	c := &chat{target: target, whole: target == "", field: newField(m.look, "", "Ask something, or tell the agent what to do")}
	m.screen = c
	return tea.Batch(m.work.readChat(m, target), task(m, func(context.Context) (app.AgentChoices, error) { return m.app.AgentChoices() }, func(_ *Model, s app.AgentChoices, _ error) tea.Cmd {
		c.style = s.Style
		return nil
	}))
}

func (c *chat) typing() bool { return true }

func (c *chat) about() string {
	if c.whole {
		return ""
	}
	return c.target
}

func (c *chat) paste(_ *Model, s string) tea.Cmd { c.field.paste(s); return nil }

// here reports whether the agent works in this chat.
func (c *chat) here(w *work) bool { return w.agent.Busy && w.agent.Target == c.about() }

func (c *chat) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	w := m.work
	switch k.String() {
	case "esc":
		m.screen = w
	case "enter":
		words := c.field.value()
		if words == "" {
			return nil
		}
		target := c.about()
		return m.toAgent(target, func(ctx context.Context) error { return w.ws.Say(ctx, target, words) }, func(m *Model) tea.Cmd {
			c.up = 0
			if c.field.value() == words {
				c.field.set("")
			}
			return w.readChat(m, target)
		})
	case "tab":
		if c.here(w) && w.agent.Asks != nil {
			return m.openShare()
		}
		if c.here(w) && w.stepWaits() {
			return m.openStep()
		}
		return c.other(m)
	case "shift+tab":
		return c.other(m)
	case "up":
		c.up++
	case "down":
		c.up = max(0, c.up-1)
	case "pgup":
		c.up += 10
	case "pgdown":
		c.up = max(0, c.up-10)
	case "ctrl+e":
		return c.evidence(m)
	case "ctrl+p":
		return c.seen(m)
	case "ctrl+x":
		return m.stopAgent()
	default:
		c.field.key(k)
	}
	return nil
}

func (c *chat) other(m *Model) tea.Cmd {
	if c.target == "" {
		return nil
	}
	c.whole, c.up = !c.whole, 0
	return m.work.readChat(m, c.about())
}

var evidenceID = regexp.MustCompile(`\bE-[0-9]{1,9}\b`)

// evidence opens what the newest answers name.
func (c *chat) evidence(m *Model) tea.Cmd {
	p := &menu{title: "Which evidence?", since: m.opts.Now()}
	for _, t := range slices.Backward(m.work.chat.Turns) {
		ids := evidenceID.FindAllString(t.Text, -1)
		for _, d := range t.Did {
			ids = append(ids, d.Evidence...)
		}
		for _, id := range ids {
			title := m.work.evidenceTitle(id)
			if title == "" || len(p.items) == 8 || slices.ContainsFunc(p.items, func(x menuItem) bool { return x.label == id+" "+title }) {
				continue
			}
			p.items = append(p.items, menuItem{id + " " + title, "", func(m *Model) tea.Cmd { return m.showEvidence(evidenceNumber(id)) }})
		}
	}
	switch len(p.items) {
	case 0:
		return m.say("No evidence is named here yet.")
	case 1:
		return p.items[0].then(m)
	}
	m.push(p)
	return nil
}

func (c *chat) seen(m *Model) tea.Cmd {
	ws, target := m.work.ws, c.about()
	return task(m, func(ctx context.Context) (string, error) { return ws.SeenByAI(ctx, target) }, func(m *Model, text string, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		return m.read(reader{title: "What the AI sees", help: "Word for word what goes to the service with your next message, which is added at the end.", text: text})
	})
}

func (c *chat) delete(m *Model) tea.Cmd {
	w, target := m.work, c.about()
	return m.ask(question{title: "Delete this chat?", help: "Your messages and the answers go for good. Commands, evidence and findings stay.", yes: "Delete", no: "Keep", then: func(m *Model) tea.Cmd {
		return m.change(func(ctx context.Context) error { return w.ws.DeleteChat(ctx, target) }, func(m *Model) tea.Cmd { return w.readChat(m, target) })
	}})
}

func (c *chat) draw(m *Model, w, h int) []string {
	l, x := m.look, m.work
	names, at := []string{wholeEngagement}, 0
	if c.target != "" {
		names = []string{c.target, wholeEngagement}
		if c.whole {
			at = 1
		}
	}
	right := ""
	if c.style != "" && w >= twoPanes {
		right = c.style + " answers"
	}
	rows := append(x.header(m, w), l.tabs(w, "Chat", names, at, right)...)
	body := h - len(rows) - 2
	side := 0
	if w >= threePanes {
		side = 38
	}
	talk := func(w, h int) []string {
		return append(c.talk(m, w, h-3), c.field.box(l, w, m.top() == nil)...)
	}
	if side == 0 {
		rows = append(rows, inset(block(talk(w-4, body), w-4, body), 2)...)
	} else {
		rows = append(rows, l.split(w, body, side, false, talk, func(w, _ int) []string { return c.facts(m, w) })...)
	}
	keys := []hint{{"enter", "send"}}
	switch {
	case c.here(x) && (x.stepWaits() || x.agent.Asks != nil):
		keys = append(keys, hint{"tab", "to the question"})
	case c.target != "":
		keys = append(keys, hint{"tab", "other chat"})
	}
	if x.agent.Busy {
		keys = append(keys, hint{"^X", "stop agent"})
	}
	keys = append(keys, hint{"^E", "open evidence"}, hint{"^P", "what the AI sees"})
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"esc", "back"}})...)
}

// talk draws the newest messages, and only as many as can be seen.
func (c *chat) talk(m *Model, w, h int) []string {
	l, x := m.look, m.work
	const label = 8
	in := w - label
	turn := func(who string, rows []string) []string {
		out := []string{""}
		for i, r := range rows {
			if i > 0 {
				who = ""
			}
			out = append(out, l.key.Render(who+spaces(label-cellWidth(who)))+r)
		}
		return out
	}
	var end []string
	switch {
	case c.here(x) && x.agent.Asks != nil:
		end = turn("", append(wrap("May the AI read "+x.agent.Asks.What+"?", in, l.bold), l.hints(in, []hint{{"tab", "to see the exact text and answer"}}, nil)))
	case c.here(x) && x.stepWaits():
		s := x.agent.Step
		rows := []string{ends(in, nil, []span{{"Approve this step?", l.bold}}, []span{{s.Risk, l.attention}})}
		rows = append(rows, wrapCommand(s.Check.Command, in, l.plain)...)
		end = turn("", append(rows, l.hints(in, []hint{{"tab", "to everything about it, then enter to run it"}}, nil)))
	case c.here(x):
		end = turn("Agent", x.live(m, in))
	case !x.agent.Busy && x.agent.Target == c.about():
		if rows := x.problem(l, in, ""); rows != nil {
			end = turn("", rows)
		}
	}
	if len(x.chat.Turns) == 0 && len(end) == 0 {
		return block(append([]string{"", l.bold.Render("Nothing was said here yet")}, wrap("The AI knows what the case holds. It gets a saved result only after you have seen the text.", w, l.dim)...), w, h)
	}
	parts, have := [][]string{end}, len(end)
	for _, t := range slices.Backward(x.chat.Turns) {
		if have >= h+c.up {
			break
		}
		var rows []string
		who := map[string]string{"you": "You", "agent": "Agent"}[t.By]
		if t.By == "summary" {
			rows = wrap("Rogue made room: earlier messages were summarised for the AI. You can still read them above.", in, l.dim)
		} else if s := strings.TrimSpace(t.Text); s != "" {
			rows = append(wrap(s, in, l.plain), missingLine(l, in, t)...)
		}
		rows = append(rows, x.didLines(l, in, t)...)
		if len(rows) == 0 {
			continue
		}
		part := turn(who, rows)
		parts, have = append(parts, part), have+len(part)
	}
	var all []string
	for _, p := range slices.Backward(parts) {
		all = append(all, p...)
	}
	c.up = max(0, min(c.up, len(all)-h))
	to := len(all) - c.up
	return block(all[max(0, to-h):to], w, h)
}

func (c *chat) facts(m *Model, w int) []string {
	l, x := m.look, m.work
	open := 0
	for _, p := range x.snap.Ports {
		if p.IsOpen() && (c.whole || p.Host == c.target) {
			open++
		}
	}
	found := 0
	for _, f := range x.onBoard() {
		if c.whole || f.Host == c.target {
			found++
		}
	}
	about := c.about()
	if about == "" {
		about = "everything in scope"
	}
	line := func(label, text string) string { return l.fact(w, label, span{text, l.plain}) }
	out := []string{"", l.bold.Render("This chat knows about"), line("Target", about), line("Services", itoa(open)), line("Findings", itoa(found)), line("Evidence", itoa(x.chat.Known)+" read"),
		"", l.bold.Render("Hidden from the AI"), line("Passwords", "all that Rogue finds"), line("Excluded", plural(x.chat.Excluded, "entry", "entries")),
		"", l.bold.Render("Used so far")}
	if x.chat.Priced {
		out = append(out, line("This chat", "$"+money(x.chat.Used)), line("This month", "$"+money(x.chat.Month)+" of $"+money(x.chat.MonthLimit)))
	} else {
		out = append(out, line("This chat", app.Commas(x.chat.Tokens)+" tokens"))
	}
	if x.chat.AI != "" {
		out = append(out, line("AI", x.chat.AI))
	}
	return out
}
