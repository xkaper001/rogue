package ui

import (
	"context"
	"errors"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// newFinding asks for a finding about the selection, or goes on with one that
// was not finished.
func (m *Model) newFinding(t app.Target, p app.Port, evidence string) tea.Cmd {
	w := m.work
	fresh := func(m *Model) tea.Cmd {
		if len(w.snap.Evidence) == 0 {
			return m.tell("A finding needs evidence. Run an action or import a scan first.", true)
		}
		d := &app.FindingDraft{Step: "title", Host: t.Name, Port: p.Number, Protocol: p.Protocol}
		if t.Kind == app.RangeTarget || !w.seen(t.Name) {
			d.Host, d.Port, d.Protocol = "", 0, ""
		}
		if n := evidenceNumber(evidence); n != 0 {
			d.Evidence = []int64{n}
		}
		return m.findingForm(d)
	}
	return task(m, w.ws.UnfinishedFinding, func(m *Model, d *app.FindingDraft, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if d == nil {
			return fresh(m)
		}
		m.push(&menu{title: "You started a finding: " + d.Title, since: m.opts.Now(), items: []menuItem{
			{"Finish it", "It opens at the same question", func(m *Model) tea.Cmd { return m.findingForm(d) }},
			{"Start a new one", "The unfinished one is dropped", fresh},
		}})
		return nil
	})
}

// seen reports whether a finding can point to this host.
func (w *work) seen(host string) bool {
	return slices.ContainsFunc(w.snap.Ports, func(p app.Port) bool { return p.Host == host }) || w.snap.Known[host]
}

func (m *Model) findingForm(d *app.FindingDraft) tea.Cmd {
	w, before := m.work, m.screen
	if _, ok := before.(*form); ok {
		before = m.work
	}
	f := &form{
		steps: []string{"Title", "What you saw", "Severity", "Evidence", "Review"}, at: d.Step, typed: map[string]string{}, inWork: true, saved: d.Title != "",
		leave: func(m *Model) tea.Cmd { m.screen = before; return nil },
	}
	f.save = func(step string) func(context.Context) error {
		c := *d
		c.Step = step
		return func(ctx context.Context) error { return w.ws.KeepFindingDraft(ctx, c) }
	}
	f.pages = func() []page { return findingPages(m, d) }
	f.finish = func(m *Model) tea.Cmd {
		var id string
		copied := *d
		return task(m, func(ctx context.Context) (struct{}, error) {
			var err error
			id, err = w.ws.SaveFinding(ctx, copied)
			return struct{}{}, err
		}, func(m *Model, _ struct{}, err error) tea.Cmd {
			if err != nil {
				f.err = sentence(err.Error())
				return nil
			}
			m.screen = &findings{chosen: evidenceNumber(strings.TrimPrefix(id, "F-"))}
			said := id + " is saved. Confirm it when you’re sure."
			if copied.Number != 0 {
				said = id + " is changed."
			}
			return tea.Batch(w.reload(m), m.say(said))
		})
	}
	f.show(m, d.Step)
	m.screen = f
	return nil
}

func findingPages(m *Model, d *app.FindingDraft) []page {
	about := ""
	if d.Host != "" {
		about = "About " + d.Where()
	}
	text := func(p *string) func(string) error { return func(s string) error { *p = s; return nil } }
	get := func(p *string) func() string { return func() string { return *p } }
	var severities []option
	for _, c := range app.Severities {
		severities = append(severities, option{value: c.Value, label: c.Label, help: c.Help})
	}
	var usable []app.Evidence
	for _, e := range m.work.snap.Evidence {
		if !e.Deleted {
			usable = append(usable, e)
		}
	}
	or := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	note := "It goes to Needs review."
	if d.Number != 0 {
		note = "Other evidence sends it back to Needs review."
	}
	return []page{
		{id: "title", step: "Title", title: "What’s the problem?", help: "One short line. You can change it later.", tip: about, placeholder: "Admin page can be reached",
			get: get(&d.Title), set: func(s string) error {
				if s == "" {
					return errors.New("write a few words first")
				}
				d.Title = s
				return nil
			}},
		{id: "summary", step: "What you saw", title: "What did you see?", help: "A sentence or two, in plain words.", placeholder: "The admin login page opens from outside.",
			get: get(&d.Summary), set: text(&d.Summary), optional: true},
		{id: "severity", step: "Severity", title: "How serious is it?", help: "Your best guess is fine. You can change it at review.", choices: severities,
			chosen: func() string {
				if d.Severity == "" {
					return "medium"
				}
				return d.Severity
			}, pick: func(s string) string { d.Severity = s; return "" }},
		{id: "evidence", step: "Evidence", title: "What shows it?", help: "Choose at least one saved result.",
			items: func() (out []option) {
				for _, e := range usable {
					out = append(out, option{label: e.ID + " " + e.Title, help: e.About, right: moment(e.At, m.opts.Now())})
				}
				return out
			},
			marked: func(i int) bool { return slices.Contains(d.Evidence, usable[i].Number) },
			toggle: func(i int) {
				if at := slices.Index(d.Evidence, usable[i].Number); at >= 0 {
					d.Evidence = slices.Delete(slices.Clone(d.Evidence), at, at+1)
				} else {
					d.Evidence = append(slices.Clone(d.Evidence), usable[i].Number)
				}
			},
			enough: func() error {
				if len(d.Evidence) == 0 {
					return errors.New("choose at least one. Space turns a line on or off")
				}
				return nil
			}},
		{id: "uncertain", step: "Review", hidden: true, next: "review", title: "What are you not sure about?", help: "Say what nobody has checked yet.", placeholder: "Nobody tried to sign in",
			get: get(&d.Uncertain), set: text(&d.Uncertain), optional: true},
		{id: "fix", step: "Review", hidden: true, next: "review", title: "How could it be fixed?", help: "One or two sentences for the report.", placeholder: "Limit the page to the office network",
			get: get(&d.Fix), set: text(&d.Fix), optional: true},
		{id: "review", step: "Review", title: "Ready to save", help: "Choose any line to change it.", finish: "Save finding", note: note, review: func() []option {
			return []option{
				{value: "title", label: "Title", right: d.Title}, {value: "summary", label: "What you saw", right: or(d.Summary)},
				{value: "severity", label: "Severity", right: d.Severity}, {value: "evidence", label: "Evidence", right: evidenceNames(d.Evidence)},
				{value: "uncertain", label: "Not sure about", right: or(d.Uncertain)}, {value: "fix", label: "How to fix it", right: or(d.Fix)},
			}
		}},
	}
}
