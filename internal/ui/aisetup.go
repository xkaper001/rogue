package ui

import (
	"cmp"
	"context"
	"errors"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

var aiSteps = []string{"Service", "Key", "Model", "Check"}

// addAI asks about a new service. It contacts nobody before the key is there.
func (m *Model) addAI() tea.Cmd {
	return task(m, func(context.Context) (app.AIDraft, error) { return m.app.LoadAIDraft() }, func(m *Model, d app.AIDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		m.aiForm(&d, m.screen, true)
		return nil
	})
}

// changeAI shows the answers about a service, to change any of them.
func (m *Model) changeAI(p app.AI) tea.Cmd {
	m.aiForm(&app.AIDraft{AI: p, Local: p.Local(), Step: "review"}, m.screen, false)
	return nil
}

func (m *Model) aiForm(d *app.AIDraft, back screen, isNew bool) {
	var models []app.AIModel
	f := &form{steps: aiSteps, at: d.Step, typed: map[string]string{}, saved: isNew && d.Step != "", changes: !isNew}
	f.save = func(step string) func(context.Context) error {
		c := *d
		c.Step = step
		return func(context.Context) error {
			if !isNew {
				return nil // saved at the end, once it was tested
			}
			return m.app.SaveAIDraft(c)
		}
	}
	f.leave = func(m *Model) tea.Cmd {
		if m.first != nil && back == screen(m.first) {
			return m.backToSetup("ai")
		}
		m.screen = back
		if isNew {
			return nil
		}
		return do(m, func(context.Context) error { return m.app.DropKey(&d.AI) }, nil)
	}
	check := func(m *Model) tea.Cmd { return m.checkAI(d, f, back, isNew) }
	f.finish = check
	f.pages = func() []page { return m.aiPages(d, models, f) }
	f.done = func(m *Model) tea.Cmd {
		if f.at != "key" {
			return check(m)
		}
		m.busy = "Asking " + d.Host() + " for its models…"
		return task(m, func(ctx context.Context) ([]app.AIModel, error) { return m.app.AIModels(ctx, d.AI) }, func(m *Model, list []app.AIModel, err error) tea.Cmd {
			m.busy = ""
			if m.screen != screen(f) || f.at != "key" {
				return nil
			}
			if models = list; err != nil && !errors.Is(err, context.Canceled) {
				// Some services have no list. The name can still be typed.
				f.show(m, "model name")
				f.err = "No list of models: " + err.Error() + ". You can type the name."
				return nil
			}
			if f.show(m, "model"); len(list) == 0 {
				f.show(m, "model name")
			}
			return nil
		})
	}
	if d.Step == "" || d.Step == "model" { // the list was not saved
		d.Step = map[string]string{"": "kind", "model": "key"}[d.Step]
	}
	f.show(m, d.Step)
	m.screen = f
}

func (m *Model) aiPages(d *app.AIDraft, models []app.AIModel, f *form) []page {
	kind := "online"
	if d.Local {
		kind = "local"
	}
	example, tip := "https://api.example.com/v1", "Setup only asks it for a list of models and sends one short test message."
	keyHelp := "Your AI service gives you this. It works like a password."
	if d.Local {
		example = "http://localhost:11434/v1"
		tip = "Rogue starts nothing. The program that runs the model has to be running already."
		keyHelp = "Most AIs on your own computer need none. Then leave this empty."
	}
	list := make([]option, 0, len(models)+1)
	for _, x := range models {
		o := option{value: x.Name, label: x.Name}
		if x.Window > 0 {
			o.right = "reads " + app.Commas(int64(x.Window)) + " tokens"
		}
		list = append(list, o)
	}
	list = append(list, option{value: "", label: "Type a name", help: "If yours isn’t listed"})
	choose := func(name string, window int) {
		if name != d.Model {
			if d.Model = name; window > 0 {
				d.Window = window
			}
			d.Priced, d.In, d.Out = false, 0, 0 // every model has its own price
		}
	}
	dollars := func(to *float64) func(string) error {
		return func(s string) (err error) {
			v, err := app.Dollars(s)
			if err == nil {
				*to = v
			}
			return err
		}
	}
	limit := func(to *float64) func(string) error {
		return func(s string) error {
			v, err := app.Dollars(s)
			if err == nil && v == 0 {
				err = errors.New("a limit must be more than zero")
			}
			if err == nil {
				*to = v
			}
			return err
		}
	}
	return []page{
		{id: "kind", step: "Service", title: "Which AI should Rogue use?", help: "It plans and explains. You can change it at any time.",
			choices: []option{{value: "online", label: "An online service", help: "You’ll need an account and a key from them"},
				{value: "local", label: "An AI on this computer", help: "Private, but needs a fairly powerful machine"}},
			chosen: func() string { return kind }, pick: func(s string) string { d.Local = s == "local"; return "" }},
		{id: "address", step: "Service", title: "What’s the service’s address?", help: "Any service that works like OpenAI’s. You’ll find this in its help pages.", placeholder: example, tip: tip,
			get: func() string { return d.Address }, set: func(s string) error {
				before := d.Address
				err := m.app.SetAddress(&d.AI, s)
				if d.Address != before {
					f.editing = false // another service has another key and other models
				}
				return err
			}},
		{id: "key", step: "Key", title: "What’s your key?", help: keyHelp, secret: true, next: "done",
			tip: "Saved in this computer’s keychain. It’s only ever sent to " + app.Escape(d.Host()) + ". A separate key with its own spending limit is safest. For a key in an environment variable, type $ and its name.",
			get: func() string { return "" }, set: func(s string) error {
				if s == "" && d.KeyFrom != "" {
					return nil // the one from before
				}
				return m.app.SetKey(&d.AI, s)
			}},
		{id: "model", step: "Model", hidden: true, title: "Which model?", help: "These are the ones your key can use.", choices: list,
			chosen: func() string { return cmp.Or(d.Model, list[0].value) }, pick: func(s string) string {
				if s == "" {
					return "model name"
				}
				for _, x := range models {
					if x.Name == s {
						choose(s, x.Window)
					}
				}
				return "done"
			}},
		{id: "model name", step: "Model", hidden: true, next: "done", title: "What is the model called?", help: "Exactly as the service writes it.", placeholder: "example-large",
			get: func() string { return d.Model }, set: func(s string) error {
				if s == "" {
					return errors.New("type a name")
				}
				choose(s, 0)
				return nil
			}},
		{id: "window", step: "Model", hidden: true, title: "How much does it read at once?", help: "In tokens. One is about three quarters of a word. The service’s help pages say how many.", placeholder: "128000",
			get: func() string { return itoa(d.Window) }, set: func(s string) error {
				n, err := app.Count(s)
				if err == nil {
					d.Window = int(n)
				}
				return err
			}},
		{id: "thinking", step: "Model", hidden: true, title: "How much should it think?", help: "More thinking is slower and costs more. Not every model has this.",
			choices: []option{{value: "", label: "As the service decides"}, {value: "low", label: "Low"}, {value: "medium", label: "Medium"}, {value: "high", label: "High"}},
			chosen:  func() string { return d.Thinking }, pick: func(s string) string { d.Thinking = s; return "review" }},
		{id: "in", step: "Model", hidden: true, next: "out", title: "What does a million tokens cost that you send?", help: "In dollars. The service’s price list calls this input. Type 0 if it costs nothing.", placeholder: "3.00",
			get: func() string { return priceText(d.Priced, d.In) }, set: dollars(&d.In)},
		{id: "out", step: "Model", hidden: true, prev: "in", joined: true, next: "review", title: "And a million tokens that it writes?", help: "In dollars. The price list calls this output.", placeholder: "15.00",
			get: func() string { return priceText(d.Priced, d.Out) }, set: func(s string) error {
				err := dollars(&d.Out)(s)
				d.Priced = d.Priced || err == nil
				return err
			}},
		{id: "job", step: "Check", hidden: true, next: "review", title: "How much may one job cost?", help: "In dollars. The agent warns you at 90%, and stops at the limit.", placeholder: "5.00",
			get: func() string { return money(d.JobLimit) }, set: limit(&d.JobLimit)},
		{id: "month", step: "Check", hidden: true, next: "review", title: "How much may a whole month cost?", help: "In dollars, for all your workspaces together.", placeholder: "40.00",
			get: func() string { return money(d.MonthLimit) }, set: limit(&d.MonthLimit)},
		{id: "tokens", step: "Check", hidden: true, next: "review", title: "How many tokens may one job use?", help: "This limit counts while the price is not known.", placeholder: "1000000",
			get: func() string { return app.Commas(d.JobTokens) }, set: func(s string) error {
				n, err := app.Count(s)
				if err == nil {
					d.JobTokens = n
				}
				return err
			}},
		{id: "review", step: "Check", hidden: true, title: "Is this right?", help: "Choose a line to change it.", finish: "Test and save", note: "sends one short test message",
			review: func() []option {
				d.Fill()
				line := func(id, label, value string) option { return option{value: id, label: label, right: value} }
				return append([]option{line("address", "Address", d.Address), line("key", "Key", app.KeyPlace(d.AI)), line("model name", "Model", d.Model),
					line("window", "Reads at once", app.Commas(int64(d.Window))+" tokens"), line("thinking", "Thinking", thinkingText(d.Thinking)), line("in", "Price", priceLine(d.AI))}, limitLines(d.AI, line)...)
			}},
	}
}

func limitLines(p app.AI, line func(id, label, value string) option) []option {
	if !p.Priced {
		return []option{line("tokens", "Job limit", app.Commas(p.JobTokens)+" tokens")}
	}
	return []option{line("job", "Job limit", "$"+money(p.JobLimit)), line("month", "Month limit", "$"+money(p.MonthLimit))}
}

func thinkingText(s string) string {
	if s == "" {
		return "as the service decides"
	}
	return s
}

func priceText(known bool, v float64) string {
	if !known {
		return ""
	}
	return money(v)
}

func priceLine(p app.AI) string {
	switch {
	case !p.Priced:
		return "not known"
	case p.In == 0 && p.Out == 0:
		return "free"
	}
	return "$" + money(p.In) + " in, $" + money(p.Out) + " out"
}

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
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, m.app.TestAI(ctx, p) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		m.busy = ""
		if err != nil {
			c.err = sentence(err.Error())
			return nil
		}
		c.ok, c.d.Tested = true, m.opts.Now()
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
				return tea.Batch(s.load(m), m.sameCase(), said)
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
	left := []hint{{"enter", "test again"}, {"c", "change"}}
	switch {
	case c.ok:
		add(wrap("Your AI is ready", bw, l.bold)...)
		add(wrap("We sent a short test message, with nothing about your work in it.", bw, l.dim)...)
		left = []hint{{"enter", "yes, use it"}, {"p", "add the price"}, {"t", "test again"}, {"c", "change"}}
	case c.err != "":
		add(wrap("That did not work", bw, l.bold)...)
		add(wrap(c.err, bw, l.danger)...)
	default:
		add(wrap("Testing your AI", bw, l.bold)...)
		add(wrap("With a short message that has nothing about your work in it.", bw, l.dim)...)
	}
	add("", l.fact(bw, "Service", span{p.Host(), l.plain}), l.fact(bw, "Model", span{p.Model, l.plain}),
		l.fact(bw, "Reads at once", span{app.Commas(int64(p.Window)) + " tokens", l.plain}), l.fact(bw, "Key", span{app.KeyPlace(p), l.plain}))
	add(aiMoney(l, bw, p)...)
	if !p.Priced {
		add("")
		add(wrap("Rogue can’t hold you to a spending limit without the price. Add it now, or the agent will stop at a token limit instead.", bw, l.attention)...)
	}
	at := middle(w, h-4, bw, len(body))
	rows = append(rows, block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	return append(block(rows, w, h-2), l.footer(w, left, []hint{{"?", "explain"}, {"esc", "back"}})...)
}

func aiMoney(l look, w int, p app.AI) []string {
	st := l.plain
	if !p.Priced {
		st = l.attention
	}
	out := []string{l.fact(w, "Price", span{priceLine(p), st})}
	for _, o := range limitLines(p, func(id, label, value string) option { return option{value: id, label: label, right: value} }) {
		out = append(out, l.fact(w, o.label, span{o.right, l.plain}))
	}
	return out
}

func (c *aiCheck) explain(*Model) explanation {
	return explanation{title: "AI service", kind: "question", text: "The test shows that the address, the key and the model fit together, and that the model can use Rogue’s tools.",
		matters: "Whatever the agent reads goes to this service. Rogue takes out passwords and excluded systems first, but it can miss unusual ones", next: "Check whether the service keeps what you send, and whether your client allows it."}
}

// aiList is the settings page with the services.
type aiList struct {
	list    []app.AI
	loaded  bool
	at, top int
	dollars float64
	tokens  int64
}

func (s *aiList) load(m *Model) tea.Cmd {
	type found struct {
		list    []app.AI
		dollars float64
		tokens  int64
	}
	return task(m, func(context.Context) (f found, err error) {
		var err2 error
		f.list, err = m.app.AIs()
		f.dollars, f.tokens, err2 = m.app.Spent()
		return f, errors.Join(err, err2)
	}, func(m *Model, f found, err error) tea.Cmd {
		s.list, s.dollars, s.tokens, s.loaded = f.list, f.dollars, f.tokens, true
		s.at = max(0, min(s.at, len(s.list)-1))
		if err != nil {
			return m.problem(err)
		}
		return nil
	})
}

func (s *aiList) key(m *Model, back *settings, k tea.KeyPressMsg) tea.Cmd {
	if at, ok := move(k, s.at, len(s.list)); ok {
		s.at = max(0, at)
		return nil
	}
	key := k.String()
	if key == "n" {
		return m.addAI()
	}
	if len(s.list) == 0 {
		return nil
	}
	p := s.list[s.at]
	switch key {
	case "enter":
		if m.w < twoPanes && !back.open {
			back.open = true
			return nil
		}
		return m.changeAI(p)
	case "t":
		m.aiForm(&app.AIDraft{AI: p, Local: p.Local(), Step: "review"}, back, false)
		if f, ok := m.screen.(*form); ok {
			return f.finish(m)
		}
		return nil
	case "d":
		return do(m, func(context.Context) error { return m.app.DefaultAI(p.ID) }, func(m *Model) tea.Cmd {
			return tea.Batch(s.load(m), m.say("The agent uses "+p.Model+" from now on."))
		})
	case "x":
		return m.ask(question{title: "Remove " + p.Model + " at " + p.Host() + "?", help: "Rogue forgets it and its key. Your workspaces and chats stay.", yes: "Remove", no: "Keep",
			then: func(m *Model) tea.Cmd {
				return do(m, func(context.Context) error { return m.app.RemoveAI(p.ID) }, func(m *Model) tea.Cmd { return tea.Batch(s.load(m), m.sameCase()) })
			}})
	}
	return nil
}

func (s *aiList) keys(m *Model, open bool) []hint {
	keys := []hint{{"n", "add AI"}}
	if len(s.list) > 0 {
		does := "change"
		if m.w < twoPanes && !open {
			does = "details"
		}
		keys = append(keys, hint{"enter", does}, hint{"t", "test"}, hint{"d", "make default"}, hint{"x", "remove"})
	}
	return keys
}

func (s *aiList) drawList(m *Model, w, h int) []string {
	l := m.look
	out := append([]string{""}, wrap("Any service that works like OpenAI’s, including ones on your own computer.", w, l.dim)...)
	out = append(out, "")
	if !s.loaded {
		return append(out, l.dim.Render(" Reading the list…"))
	}
	if len(s.list) == 0 {
		out = append(out, l.bold.Render("No AI yet"))
		return append(out, wrap("Rogue works without one. With an AI you can ask questions, and let an agent plan and work with you. Press n to add one.", w, l.dim)...)
	}
	room := max(1, (h-len(out)-1)/2)
	s.top = window(s.top, s.at, len(s.list), room)
	for i := s.top; i < min(len(s.list), s.top+room); i++ {
		p := s.list[i]
		right := span{"", l.dim}
		if p.Default {
			right = span{"in use", l.good}
		}
		help := p.Host()
		if p.Local() {
			help += ", on this computer"
		}
		out = append(out, l.row(w, i == s.at, []span{{p.Model, l.plain}}, []span{right}), l.under(w, i == s.at, help))
	}
	return out
}

func (s *aiList) drawOne(m *Model, w, _ int) []string {
	l := m.look
	if len(s.list) == 0 {
		return nil
	}
	p := s.list[s.at]
	out := []string{"", l.bold.Render(cut(app.Escape(p.Model), w, "…")), ""}
	add := func(rows ...string) { out = append(out, rows...) }
	add(l.fact(w, "Address", span{p.Address, l.plain}), l.fact(w, "Key", span{app.KeyPlace(p), l.plain}), l.fact(w, "Tested", span{ago(p.Tested, m.opts.Now()), l.plain}),
		l.fact(w, "Reads at once", span{app.Commas(int64(p.Window)) + " tokens", l.plain}), l.fact(w, "Thinking", span{thinkingText(p.Thinking), l.plain}), "")
	add(aiMoney(l, w, p)...)
	used := "$" + money(s.dollars) + " used this month"
	if s.dollars == 0 && s.tokens > 0 {
		used = app.Commas(s.tokens) + " tokens used this month"
	}
	add(l.dim.Render(used + ", in all workspaces"))
	add("")
	return append(out, wrap("Your key stays on this computer. A separate key with its own limit is safest.", w, l.dim)...)
}

// money writes an amount with two decimals, or more if it is very small.
func money(v float64) string {
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 4, 64), "00")
}

// sameCase loads the open workspace again, because whether there is an AI decides
// what its screen shows.
func (m *Model) sameCase() tea.Cmd {
	if m.work == nil {
		return nil
	}
	return m.work.reload(m)
}
