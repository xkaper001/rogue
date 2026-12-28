package ui

import (
	"context"
	"errors"
	"time"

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
	var lines []option // the same, as they are shown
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
	f.pages = func() []page { return m.aiPages(d, models, lines, f) }
	f.done = func(m *Model) tea.Cmd {
		if f.at != "key" {
			return check(m)
		}
		return f.fetch(m)
	}
	f.fetch = func(m *Model) tea.Cmd {
		from := f.at
		m.busy = "Asking " + d.Host() + " for its models…"
		return task(m, func(ctx context.Context) ([]app.AIModel, error) { return m.app.AIModels(ctx, d.AI) }, func(m *Model, list []app.AIModel, err error) tea.Cmd {
			m.busy = ""
			if m.screen != screen(f) || f.at != from {
				return nil
			}
			f.note = ""
			if models, lines = list, modelLines(list); err != nil && !errors.Is(err, context.Canceled) {
				// Some services have no list. The name can still be typed.
				f.show(m, "model name")
				f.err = "No list of models: " + err.Error() + ". You can type the name."
				return nil
			}
			if len(list) == 0 {
				f.show(m, "model name")
				return nil
			}
			f.note = refresh(&d.AI, list, m.opts.Now())
			f.show(m, "model")
			return nil
		})
	}
	if d.Step == "" || d.Step == "model" { // the list was not saved
		d.Step = map[string]string{"": "kind", "model": "key"}[d.Step]
	}
	f.show(m, d.Step)
	m.screen = f
}

func (m *Model) aiPages(d *app.AIDraft, models []app.AIModel, lines []option, f *form) []page {
	kind := "online"
	if d.Local {
		kind = "local"
	}
	example, tip := "https://api.example.com/v1", "Choose one, or type any other. Setup only asks it for a list of models and sends one short test message."
	keyHelp := "Your AI service gives you this. It works like a password."
	if d.Local {
		example = "http://localhost:11434/v1"
		tip = "Rogue starts nothing. The program that runs the model has to be running already."
		keyHelp = "Most AIs on your own computer need none. Then leave this empty."
	}
	var services []option
	for _, s := range app.KnownAIs(d.Local) {
		services = append(services, option{value: s.Address, label: s.Name})
	}
	choose := func(name string) {
		before := d.AI
		d.TakeNamed(name, models, m.opts.Now())
		if note := changed(before, d.AI, models); note != "" || before.Model != d.Model {
			f.note = note
		}
	}
	list := ""
	if len(lines) > 0 {
		list = "model"
	}
	onward := "done"
	if f.editing {
		onward = "review"
	}
	dollars := func(keep func(float64, time.Time)) func(string) error {
		return func(s string) error {
			v, err := app.Dollars(s)
			if err == nil {
				keep(v, m.opts.Now())
				f.note = ""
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
		{id: "address", step: "Service", title: "What’s the service’s address?", help: "Any service that works like OpenAI’s. You’ll find this in its help pages.", placeholder: example, tip: tip, known: services,
			get: func() string {
				if d.Address == "" && d.Local {
					return services[0].value // most often it is this one
				}
				return d.Address
			}, set: func(s string) error {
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
		{id: "model", step: "Model", hidden: true, title: "Which model?", help: "Type a few letters to find one your key can use.", placeholder: "search for a model", choices: lines,
			other:  &option{label: "Type a name", right: "if yours isn’t listed"},
			chosen: func() string { return d.Model }, facts: func(name string, w int) []string { return modelFacts(m.look, d.AI, models, name, w) },
			brief: func(name string, w int) []string { return modelBrief(m.look, d.AI, models, name, w) },
			able:  func(name string) error { return fits(d.AI, models, name) },
			pick: func(name string) string {
				if name == "" {
					if typed := f.field.value(); typed != "" {
						f.typed["model name"] = typed
					}
					return "model name"
				}
				choose(name)
				return onward
			}},
		{id: "model name", step: "Model", hidden: true, prev: list, next: "done", title: "What is the model called?", help: "Exactly as the service writes it.", placeholder: "example-large",
			get: func() string { return d.Model }, set: func(s string) error {
				if s == "" {
					return errors.New("type a name")
				}
				if err := fits(d.AI, models, s); err != nil {
					return err
				}
				choose(s)
				return nil
			}},
		{id: "window", step: "Model", hidden: true, title: "How much does it read at once?", help: "In tokens. One is about three quarters of a word. The service’s help pages say how many.", placeholder: "128000",
			get: func() string { return itoa(d.Window) }, set: func(s string) error {
				n, err := app.Count(s)
				if err == nil {
					d.TypeWindow(int(n))
					f.note = ""
				}
				return err
			}},
		{id: "thinking", step: "Model", hidden: true, title: "How much should it think?", help: "More thinking is slower and costs more. Not every model has this.",
			choices: []option{{value: "", label: "As the service decides"}, {value: "low", label: "Low"}, {value: "medium", label: "Medium"}, {value: "high", label: "High"}},
			chosen:  func() string { return d.Thinking }, pick: func(s string) string { d.Thinking = s; return "review" }},
		{id: "in", step: "Model", hidden: true, next: "out", title: "What does a million tokens cost that you send?", help: "In dollars. The service’s price list calls this input. Type 0 if it costs nothing.", placeholder: "3.00",
			get: func() string { return priceText(d.Priced, d.In) }, set: dollars(d.TypeIn)},
		{id: "out", step: "Model", hidden: true, prev: "in", joined: true, next: "review", title: "And a million tokens that it writes?", help: "In dollars. The price list calls this output.", placeholder: "15.00",
			get: func() string { return priceText(d.Priced, d.Out) }, set: dollars(d.TypeOut)},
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
				return append([]option{line("address", "Address", d.Address), line("key", "Key", app.KeyPlace(d.AI)), {value: "model name", label: "Model", right: d.Model, open: f.fetch},
					line("window", "Reads at once", app.Commas(int64(d.Window))+" tokens"), line("thinking", "Thinking", thinkingText(d.Thinking)), line("in", "Price", priceLine(d.AI)+priceSource(d.AI))}, limitLines(d.AI, line)...)
			}},
	}
}
