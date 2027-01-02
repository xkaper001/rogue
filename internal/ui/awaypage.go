package ui

import (
	"context"
	"errors"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// awayList is the page about what happens without the operator.
type awayList struct {
	minutes int            // that tools on another host go on. See app.Away
	usual   app.BriefUsual // everywhere
	here    app.BriefUsual // in the open workspace
}

func (p *awayList) load(m *Model) tea.Cmd {
	w := m.work
	return task(m, func(ctx context.Context) (awayList, error) {
		var now awayList
		var err, err2 error
		now.minutes = m.app.Away()
		if now.usual, err = m.app.BriefUsual(); w != nil {
			now.here, err2 = w.ws.BriefUsual(ctx)
		}
		return now, errors.Join(err, err2)
	}, func(m *Model, now awayList, err error) tea.Cmd {
		if *p = now; err != nil {
			return m.problem(err)
		}
		return nil
	})
}

// awayChoices are how long tools on another host go on without Rogue.
var awayChoices = []struct {
	minutes int
	label   string
}{{5, "after 5 minutes"}, {0, "after 30 minutes"}, {120, "after 2 hours"}, {480, "after 8 hours"}, {-1, "never, always let them finish"}}

func awayAt(minutes int) int {
	for i, c := range awayChoices {
		if c.minutes == minutes {
			return i
		}
	}
	return 1
}

// The lines of the page.
const (
	longestLine = iota
	budgetLine
	stopLine
)

func (p *awayList) choices(*Model) []choice {
	return []choice{
		{"The agent on its own", "Longest run", timeText(p.usual.Time), "Fills in each new brief. You still approve every one", func(m *Model) tea.Cmd { return p.chooseTime(m, false) }},
		{"", "AI budget per job", "$" + money(p.usual.Dollars), "Fills in each new brief too", func(m *Model) tea.Cmd { return p.chooseBudget(m, false) }},
		{"If Rogue closes or this computer disconnects", "Stop scans", awayChoices[awayAt(p.minutes)].label, "On another machine. Tools on this computer always stop with Rogue", p.chooseStop},
	}
}

// key takes w, which changes a line for the open workspace only.
func (p *awayList) key(m *Model, at int, k tea.KeyPressMsg) tea.Cmd {
	if k.String() != "w" {
		return nil
	}
	switch {
	case m.work == nil:
		return m.say("Open a workspace first, to change this for that one only.")
	case at == longestLine:
		return p.chooseTime(m, true)
	case at == budgetLine:
		return p.chooseBudget(m, true)
	}
	return m.say("This one is the same for every workspace.")
}

func (p *awayList) save(here bool, change func(*app.BriefUsual)) func(*Model) tea.Cmd {
	return func(m *Model) tea.Cmd {
		u, w := p.usual, m.work
		if here {
			u = p.here
		}
		change(&u)
		return do(m, func(ctx context.Context) error {
			if here {
				return w.ws.SetBriefUsual(ctx, &u)
			}
			return m.app.SetBriefUsual(u)
		}, func(m *Model) tea.Cmd { return tea.Batch(p.load(m), m.say("Saved. It fills in the next brief.")) })
	}
}

// menu asks for one of a few values, or another one.
func (p *awayList) menu(m *Model, title string, here bool, items []menuItem, at int) tea.Cmd {
	help := "It only fills in new briefs. You approve each one before the agent works."
	if here {
		title += " in " + m.work.snap.Name
		if p.here.Here {
			items = append(items, menuItem{"The same as everywhere", "Forgets both limits for this workspace", func(m *Model) tea.Cmd {
				ws := m.work.ws
				return do(m, func(ctx context.Context) error { return ws.SetBriefUsual(ctx, nil) }, p.load)
			}})
		}
	}
	m.push(&menu{title: title, help: help, items: items, at: at, since: m.opts.Now()})
	return nil
}

func (p *awayList) now(here bool) app.BriefUsual {
	if here {
		return p.here
	}
	return p.usual
}

func (p *awayList) chooseTime(m *Model, here bool) tea.Cmd {
	var items []menuItem
	hours := []time.Duration{time.Hour, 4 * time.Hour, 8 * time.Hour}
	at := len(hours)
	for i, h := range hours {
		if h == p.now(here).Time {
			at = i
		}
		items = append(items, menuItem{timeText(h), "", p.save(here, func(u *app.BriefUsual) { u.Time = h })})
	}
	items = append(items, menuItem{"Something else", "", func(m *Model) tea.Cmd {
		return m.askValue(prompt{title: "How many hours?", help: "Such as 6, or 90m. A week is the most.", field: newField(m.look, "", "6")}, func(s string) (func(*Model) tea.Cmd, error) {
			t, err := app.Hours(s)
			return p.save(here, func(u *app.BriefUsual) { u.Time = t }), err
		})
	}})
	return p.menu(m, "Longest run", here, items, at)
}

func (p *awayList) chooseBudget(m *Model, here bool) tea.Cmd {
	var items []menuItem
	amounts := []float64{2, 5, 10}
	at := len(amounts)
	for i, a := range amounts {
		if a == p.now(here).Dollars {
			at = i
		}
		items = append(items, menuItem{"$" + money(a), "", p.save(here, func(u *app.BriefUsual) { u.Dollars = a })})
	}
	items = append(items, menuItem{"Something else", "", func(m *Model) tea.Cmd {
		return m.askValue(prompt{title: "How much may a job spend on AI?", help: "In dollars. If Rogue doesn’t know the price of your AI, the brief counts tokens instead.", field: newField(m.look, "", "7.50")}, func(s string) (func(*Model) tea.Cmd, error) {
			v, err := app.Dollars(s)
			if err == nil && v < 0.01 {
				err = errors.New("a limit must be more than zero")
			}
			return p.save(here, func(u *app.BriefUsual) { u.Dollars = v }), err
		})
	}})
	return p.menu(m, "AI budget per job", here, items, at)
}

// askValue asks for one value that is checked before it is used.
func (m *Model) askValue(q prompt, read func(string) (func(*Model) tea.Cmd, error)) tea.Cmd {
	p := &q
	p.does = "save"
	p.use = func(m *Model, text string) tea.Cmd {
		then, err := read(text)
		if err != nil {
			p.err = sentence(err.Error())
			return nil
		}
		m.pop()
		return then(m)
	}
	m.push(p)
	return nil
}

func (p *awayList) chooseStop(m *Model) tea.Cmd {
	q := &menu{title: "Stop scans when disconnected", help: "For tools on another machine, when Rogue closes or the connection drops.", at: awayAt(p.minutes), since: m.opts.Now()}
	for _, c := range awayChoices {
		q.items = append(q.items, menuItem{c.label, "", func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return m.app.SetAway(c.minutes) }, func(m *Model) tea.Cmd {
				p.minutes = c.minutes
				return m.say("Saved. It counts for tools that start from now on.")
			})
		}})
	}
	m.push(q)
	return nil
}

func (p *awayList) draw(m *Model, at, w, room int) []string {
	l := m.look
	fact := func(label, value string) string { return l.fact(w, label, span{value, l.plain}) }
	var rest []string
	if m.work != nil && p.here.Here {
		rest = append(rest, "", l.label("Only in")+l.bold.Render(" "+m.work.snap.Name), fact("Longest run", timeText(p.here.Time)), fact("AI budget", "$"+money(p.here.Dollars)))
	}
	rest = append(rest, "", l.label("Always"), fact("The agent", "stops when Rogue closes, and waits for you to go on"), fact("New scans", "none start until Rogue is connected"),
		fact("Scans", "each one’s own time limit and your agreed hours still hold"), fact("AI key, case", "never sent to the tools host"), fact("Results", "removed there once they are copied here"))
	top := l.drawChoices(p.choices(m), at, w, max(9, room-len(rest)))
	return append(top, rest...)
}
