package ui

import (
	"context"
	"errors"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// newWorkspace asks for everything a workspace needs. It contacts nobody.
func (m *Model) newWorkspace(d *app.Draft) tea.Cmd {
	return task(m, func(context.Context) (*setupVPN, error) { return readSetupVPN(m.app, d), nil }, func(m *Model, v *setupVPN, _ error) tea.Cmd {
		m.screen = m.workspaceForm(d, v)
		return nil
	})
}

func (m *Model) workspaceForm(d *app.Draft, v *setupVPN) *form {
	f := &form{
		steps: []string{"Name", "Goal", "Permission", "Targets", "Never touch", "VPN", "Review"}, at: d.Step, typed: map[string]string{}, saved: d.Step != "",
		save: func(step string) func(context.Context) error {
			c := *d
			c.Step = step
			// These are changed in place, so the draft needs its own copy.
			c.Targets = slices.Clone(d.Targets)
			if d.VPN != nil {
				answers := *d.VPN
				c.VPN = &answers
			}
			return func(context.Context) error { return m.app.SaveDraft(c) }
		},
		leave: (*Model).goHome,
	}
	guarded, _ := m.app.Options.Gateway()
	f.pages = func() []page { return workspacePages(d, v, guarded) }
	f.finish = func(m *Model) tea.Cmd {
		if page, why := v.missing(); page != "" {
			f.show(m, page)
			f.editing, f.err = true, why
			return nil
		}
		copied := *d
		return task(m, func(ctx context.Context) (string, error) {
			return m.app.CreateWithVPN(ctx, copied, v.file, v.password)
		}, func(m *Model, dir string, err error) tea.Cmd {
			if err != nil && !errors.Is(err, app.ErrVPNNotKept) {
				f.err = sentence(err.Error())
				return nil
			}
			return m.openNew(dir, func(m *Model) tea.Cmd {
				if err != nil {
					return m.ask(question{title: "The VPN of this workspace was not saved", help: sentence(err.Error()) + " Without it, tools use the normal network.", yes: "Add it again", no: "Later", then: (*Model).addVPN})
				} else if copied.VPN != nil {
					return m.say("The workspace is ready. Its VPN is not connected yet: open VPN to connect it.")
				}
				return nil
			})
		})
	}
	if d.Step == "" {
		d.Step = "name"
	}
	if f.index(d.Step) < 0 { // the VPN file is gone or has changed
		d.Step = "vpnfile"
	}
	f.show(m, d.Step)
	if d.Step == "vpnfile" {
		f.err = v.problem
	}
	return f
}

func ruleItems(rules []app.Rule, exclude bool) (out []option) {
	for _, r := range rules {
		right := "excluded"
		if !exclude {
			if e, err := app.ParseRule(r.Value, false); err == nil {
				right = app.Covers(e)
			}
			if r.Whole {
				right = "whole server"
			}
		}
		out = append(out, option{value: r.Value, label: r.Value, right: right})
	}
	return out
}

func addRule(list *[]app.Rule, text string, exclude bool) (name, address bool, err error) {
	e, err := app.ParseRule(text, exclude)
	if err != nil {
		return false, false, err
	}
	for _, r := range *list {
		if r.Value == e.Value {
			return false, false, errors.New(e.Value + " is already in the list")
		}
	}
	*list = append(*list, app.Rule{Value: e.Value})
	return app.SingleName(e), app.SingleAddress(e), nil
}

func workspacePages(d *app.Draft, v *setupVPN, guarded bool) []page {
	never := "Rogue refuses any command it sees would touch these."
	if guarded {
		never = "These are always blocked, for you and for the agent."
	}
	text := func(p *string, check func(string) error) func(string) error {
		return func(s string) error {
			if check != nil {
				if err := check(s); err != nil {
					return err
				}
			}
			*p = s
			return nil
		}
	}
	remove := func(list *[]app.Rule) func(int) {
		return func(i int) { *list = append(append([]app.Rule{}, (*list)[:i]...), (*list)[i+1:]...) }
	}
	get := func(p *string) func() string { return func() string { return *p } }
	or := func(s, empty string) string {
		if s == "" {
			return empty
		}
		return s
	}
	var permissions []option
	permission := "not answered"
	for _, c := range app.Permissions {
		permissions = append(permissions, option{value: c.Value, label: c.Label, help: c.Help})
		if c.Value == d.Permission {
			permission = c.Label
		}
	}
	client := d.Permission == "client"
	if client && d.Reference != "" {
		permission += ", " + d.Reference
	}
	last := ""
	if n := len(d.Targets); n > 0 {
		last = d.Targets[n-1].Value
	}
	when := or(d.LastDay, "no end date") + ", " + or(d.Hours, "any time")
	pages := []page{
		{id: "name", step: "Name", title: "What should we call this?", help: "A short name you’ll recognise later.", placeholder: "acme-external",
			get: get(&d.Name), set: text(&d.Name, app.CheckName)},
		{id: "goal", step: "Goal", title: "What do you want to find out?", help: "One sentence is enough. It helps your report.",
			placeholder: "Check Acme’s public systems before launch", get: get(&d.Goal), set: text(&d.Goal, nil), optional: true},
		{id: "permission", step: "Permission", title: "Who said you can test this?", help: "Testing without permission can be illegal.",
			choices: permissions, chosen: get(&d.Permission), pick: func(s string) string {
				d.Permission = s
				if s == "client" {
					return "reference"
				}
				return ""
			}},
	}
	if client {
		pages = append(pages, page{id: "reference", step: "Permission", title: "What’s the client’s reference?", help: "A contract or ticket number, so the report can show it.",
			placeholder: "ACME-2026-114", get: get(&d.Reference), set: text(&d.Reference, nil), optional: true})
	}
	pages = append(pages,
		page{id: "when", step: "Permission", title: "When may you test?", help: "No limits from the client? Just press enter.",
			tip: "Outside these times, Rogue starts nothing that reaches a target.",
			choices: []option{{value: "", label: "Continue"}, {value: "lastday", label: "Last day", right: or(d.LastDay, "No end date")},
				{value: "hours", label: "Hours", right: or(d.Hours, "Any time")}},
			chosen: func() string { return "" }, pick: func(s string) string { return s }},
		page{id: "lastday", step: "Permission", hidden: true, next: "when", title: "What’s the last day of testing?", help: "Testing stops at the end of that day.",
			placeholder: "2027-01-15", get: get(&d.LastDay), set: text(&d.LastDay, app.CheckLastDay), optional: true},
		page{id: "hours", step: "Permission", hidden: true, next: "when", title: "At which hours may you test?", help: "Every day, " + app.Zone().String() + " time.",
			placeholder: "22:00-06:00", get: get(&d.Hours), set: text(&d.Hours, app.CheckHours), optional: true},
		page{id: "targets", step: "Targets", title: "What may you test?", help: "Add one at a time. Everything else needs your approval.", placeholder: "10.0.0.0/24",
			tip: "An address, a range or a name. Each one is saved when you add it.", items: func() []option { return ruleItems(d.Targets, false) },
			remove: remove(&d.Targets), add: func(s string) (string, error) {
				name, _, err := addRule(&d.Targets, s, false)
				if name {
					return "covers", err
				}
				return "", err
			}},
		page{id: "covers", step: "Targets", hidden: true, next: "targets", title: "What may you test at " + last + "?", help: "Other companies’ websites may share the same server.",
			tip: "Not sure? Choose the website. You can change this later.",
			choices: []option{{value: "", label: "Only the website", help: "Rogue won’t scan the rest of the server"},
				{value: "whole", label: "The whole server", help: "Choose this only if your permission covers it"}},
			chosen: func() string { return "" }, pick: func(s string) string {
				if n := len(d.Targets); n > 0 {
					d.Targets[n-1].Whole = s == "whole"
				}
				return "targets"
			}},
		page{id: "exclude", step: "Never touch", title: "Is anything off limits?", help: never, placeholder: "10.0.0.10",
			tip: "An address, a name or a page. Leave this empty if there’s nothing.", items: func() []option { return ruleItems(d.Excludes, true) },
			remove: remove(&d.Excludes), add: func(s string) (string, error) {
				_, address, err := addRule(&d.Excludes, s, true)
				if address {
					return "excludemore", err
				}
				return "", err
			}},
	)
	first := "it"
	if len(d.Excludes) > 0 {
		first = d.Excludes[len(d.Excludes)-1].Value
	}
	pages = append(pages,
		page{id: "excludemore", step: "Never touch", hidden: true, next: "vpn", title: "Does " + first + " have other addresses?",
			help: "A second network card or an IPv6 address would need blocking too.", placeholder: "fd00::10",
			tip: "Not sure? Ask the client. You can add more later.", items: func() []option { return ruleItems(d.Excludes, true) },
			remove: remove(&d.Excludes), add: func(s string) (string, error) { _, _, err := addRule(&d.Excludes, s, true); return "", err }})
	pages = append(pages, v.pages()...)
	pages = append(pages,
		page{id: "review", step: "Review", title: "Ready to create", help: "Choose any line to change it.", finish: "Create workspace", note: "Nothing is contacted yet.",
			review: func() []option {
				return append([]option{
					{value: "name", label: "Name", right: d.Name}, {value: "goal", label: "Goal", right: or(d.Goal, "none")},
					{value: "permission", label: "Permission", right: permission}, {value: "when", label: "When", right: when},
					{value: "targets", label: "Targets", right: itoa(len(d.Targets)) + " added"}, {value: "exclude", label: "Never touch", right: itoa(len(d.Excludes)) + " added"},
				}, v.review()...)
			}})
	return pages
}
