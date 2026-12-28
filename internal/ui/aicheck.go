package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// aiCheck tests a service, and saves it once it works.
type aiCheck struct {
	d     *app.AIDraft
	from  *form
	back  screen
	isNew bool
	err   string // why the test failed
	ok    bool
}

func (m *Model) checkAI(d *app.AIDraft, from *form, back screen, isNew bool) tea.Cmd {
	c := &aiCheck{d: d, from: from, back: back, isNew: isNew}
	m.screen = c
	return c.test(m)
}

func (c *aiCheck) typing() bool { return false }

func (c *aiCheck) test(m *Model) tea.Cmd {
	c.ok, c.err = false, ""
	c.d.Fill()
	p := c.d.AI
	m.busy = "Sending a short test message to " + p.Host() + "…"
	return task(m, func(ctx context.Context) (app.AILimits, error) { return m.app.TestAI(ctx, p) }, func(m *Model, limits app.AILimits, err error) tea.Cmd {
		m.busy = ""
		if err != nil {
			c.err = sentence(err.Error())
			return nil
		}
		c.ok, c.d.Tested, c.d.Limits = true, m.opts.Now(), app.AILimits{}
		if limits.Known() {
			c.d.Limits, c.d.Limits.At = limits, m.opts.Now()
		}
		return nil
	})
}

func (c *aiCheck) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	change := func(page string) tea.Cmd {
		c.from.editing = page != "review"
		c.from.show(m, page)
		m.screen = c.from
		return nil
	}
	switch k.String() {
	case "esc", "c":
		return change("review")
	case "p":
		return change("in")
	case "t":
		return c.test(m)
	case "enter":
		if !c.ok {
			return c.test(m)
		}
		p := c.d.AI
		save := func() error { return m.app.SaveAI(p) }
		if c.isNew {
			save = func() error { return m.app.AddAI(p) }
		}
		return do(m, func(context.Context) error { return save() }, func(m *Model) tea.Cmd {
			m.screen = c.back
			said := m.say(p.Model + " is ready.")
			if m.first != nil && c.back == screen(m.first) {
				return tea.Batch(m.setupGoesOn("workspace"), said)
			}
			if s, ok := c.back.(*settings); ok {
				return tea.Batch(s.load(m), said)
			}
			return said
		})
	}
	return nil
}

func (c *aiCheck) draw(m *Model, w, h int) []string {
	l, p := m.look, c.d.AI
	rows := m.head(w, nil, (&form{steps: aiSteps}).stepLine(l, page{step: "Check"}, w))
	bw := min(76, w-4)
	var body []string
	add := func(rows ...string) { body = append(body, rows...) }
	price := "add the price"
	if p.Priced {
		price = "change the price"
	}
	left := []hint{{"enter", "test again"}, {"c", "change"}}
	switch {
	case c.ok:
		add(wrap("Your AI is ready", bw, l.bold)...)
		add(wrap("We sent a short test message, with nothing about your work in it.", bw, l.dim)...)
		left = []hint{{"enter", "yes, use it"}, {"p", price}, {"t", "test again"}, {"c", "change"}}
	case c.err != "":
		add(wrap("That did not work", bw, l.bold)...)
		add(wrap(c.err, bw, l.danger)...)
	default:
		add(wrap("Testing your AI", bw, l.bold)...)
		add(wrap("With a short message that has nothing about your work in it.", bw, l.dim)...)
	}
	said := len(body)
	add("", l.fact(bw, "Service", span{p.Host(), l.plain}), l.fact(bw, "Model", span{p.Model, l.plain}))
	add(readsAndWrites(l, bw, p)...)
	add(l.fact(bw, "Key", span{app.KeyPlace(p), l.plain}))
	add(aiMoney(l, bw, p, "")...)
	if c.ok && p.Limits.Known() {
		add(l.facts(bw, "Rate limits", limitsText(p.Limits)+", read "+ago(p.Limits.At, m.opts.Now()), l.plain)...)
	}
	if c.from.note != "" {
		add("")
		add(wrap(c.from.note, bw, l.attention)...)
	}
	if !p.Priced {
		add("")
		add(wrap("Rogue can’t hold you to a spending limit without the price. Add it now, or the agent will stop at a token limit instead.", bw, l.attention)...)
	}
	if c.ok && len(body) > h-4 { // what was found matters more than how
		body = append(body[:1:1], body[said:]...)
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, []hint{{"?", "explain"}, {"esc", "back"}})...)
}

func (c *aiCheck) explain(*Model) explanation {
	return explanation{title: "AI service", kind: "question", text: "The test shows that the address, the key and the model fit together, and that the model can use Rogue’s tools. " + aboutLimits,
		matters: "Whatever the agent reads goes to this service. Rogue takes out passwords and excluded systems first, but it can miss unusual ones", next: "Check whether the service keeps what you send, and whether your client allows it."}
}
