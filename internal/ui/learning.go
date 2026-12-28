package ui

import (
	"context"
	"errors"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// learning is the settings page about the learner.
type learning struct {
	now app.Learner
	lab bool // it was set up
}

const learningLines = 3 // that can be changed

func (p *learning) load(m *Model) tea.Cmd {
	lab := false
	return task(m, func(context.Context) (app.Learner, error) {
		l, err1 := m.app.Learner()
		has, err2 := m.app.HasLab()
		lab = has
		return l, errors.Join(err1, err2)
	}, func(m *Model, l app.Learner, err error) tea.Cmd {
		if p.now, p.lab = l, lab; err != nil {
			return m.problem(err)
		}
		return nil
	})
}

func (p *learning) key(m *Model, s *settings, k tea.KeyPressMsg) tea.Cmd {
	count := learningLines
	if p.now.Lesson != "" {
		count++
	}
	if at, ok := move(k, s.at, count); ok {
		s.at = at
		return nil
	}
	switch k.String() {
	case "enter", "space":
		switch s.at {
		case 0:
			return m.chooseLevel(p.now.Level, p.load)
		case 1:
			yes := !p.now.Offer
			return do(m, func(context.Context) error { return m.app.OfferLevels(yes) }, p.load)
		case 2:
			return m.openLab()
		}
		return p.practise(m)
	case "e":
		q := &prompt{title: "Where should the copy go?", help: "It holds your level and what you practised, and nothing about a target.", does: "export", field: newField(m.look, "", "~/learner.json").forPath(app.PathToFile)}
		q.use = func(m *Model, to string) tea.Cmd {
			return task(m, func(context.Context) (string, error) { return m.app.ExportLearner(to) }, func(m *Model, file string, err error) tea.Cmd {
				if err != nil {
					q.err = sentence(err.Error())
					return nil
				}
				m.pop()
				return m.say("Saved in " + file + ".")
			})
		}
		m.push(q)
	case "x":
		return m.ask(question{title: "Delete everything Rogue remembers about your learning?", help: "Your workspaces, notes and findings stay. This cannot be undone.", yes: "Delete", no: "Keep", then: func(m *Model) tea.Cmd {
			return do(m, func(context.Context) error { return m.app.ForgetLearner() }, p.load)
		}})
	}
	return nil
}

func (p *learning) practise(m *Model) tea.Cmd {
	return task(m, func(context.Context) ([]app.Lesson, error) { return m.app.Lessons() }, func(m *Model, list []app.Lesson, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		for _, l := range list {
			if l.ID == p.now.Lesson {
				return m.startLesson(l, true)
			}
		}
		return nil
	})
}

func (p *learning) draw(m *Model, s *settings, w int) []string {
	l := m.look
	out := []string{"", l.bold.Render("How I want to learn")}
	add := func(rows ...string) { out = append(out, rows...) }
	offer := "off"
	if p.now.Offer {
		offer = "on"
	}
	add(l.row(w, s.at == 0, []span{{"Level", l.plain}}, []span{{app.LevelName(p.now.Level), l.good}}), l.under(w, s.at == 0, levelHelp(p.now.Level)))
	add(l.row(w, s.at == 1, []span{{"Suggest another level when it fits", l.plain}}, []span{{offer, l.good}}), l.under(w, s.at == 1, "It never changes without asking"))
	if m.w >= twoPanes { // the smallest window has no room for it
		add("", l.dim.Render("Hints come only when you ask for one."))
	}
	add("", l.bold.Render("Practice lab"))
	state := "not set up"
	if p.lab {
		state = "set up"
	}
	return append(out, l.row(w, s.at == 2, []span{{"Lab", l.plain}}, []span{{state, l.dim}}), l.under(w, s.at == 2, "A safe app to practise on, on your own machine"))
}

func (p *learning) drawDone(m *Model, s *settings, w int) []string {
	l := m.look
	out := []string{"", l.bold.Render("What I’ve learned")}
	for _, x := range p.now.Skills {
		out = append(out, ends(w, nil, []span{{x.Title, l.plain}}, []span{{x.State, l.dim}}))
	}
	if len(p.now.Skills) == 0 {
		out = append(out, l.dim.Render("Nothing yet. Press l in a workspace to choose a lesson."))
	}
	if p.now.Again != "" {
		out = append(append(out, "", l.bold.Render("Worth another look")), wrap(p.now.Again, w, l.plain)...)
		if p.now.Lesson != "" {
			out = append(out, l.row(w, s.at == learningLines, []span{{"Practise now", l.plain}}, nil))
		}
	}
	return append(append(out, ""), wrap("Kept on this computer only, with no target names.", w, l.dim)...)
}
