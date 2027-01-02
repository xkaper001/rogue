package ui

import (
	"context"
	"errors"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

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
		return append(out, l.help("Rogue works without one. With an AI you can ask questions, and let an agent plan and work with you. Press n to add one.", w)...)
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

func (s *aiList) drawOne(m *Model, w, h int) []string {
	l := m.look
	if len(s.list) == 0 {
		return nil
	}
	p := s.list[s.at]
	out := []string{"", l.bold.Render(cut(app.Escape(p.Model), w, "…")), ""}
	add := func(rows ...string) { out = append(out, rows...) }
	add(l.fact(w, "Address", span{p.Address, l.plain}), l.fact(w, "Key", span{app.KeyPlace(p), l.plain}), l.fact(w, "Tested", span{ago(p.Tested, m.opts.Now()), l.plain}),
		l.fact(w, "Thinking", span{thinkingText(p.Thinking), l.plain}))
	add(readsAndWrites(l, w, p)...)
	limits := "not known"
	if p.Limits.Known() {
		limits = limitsText(p.Limits) + ", read " + ago(p.Limits.At, m.opts.Now())
	}
	add(l.facts(w, "Rate limits", limits, l.plain)...)
	add("")
	when := ""
	if p.Priced && !p.PriceAt.IsZero() {
		when = "typed " + ago(p.PriceAt, m.opts.Now())
		if p.PriceFrom == app.FromService {
			when = "read " + ago(p.PriceAt, m.opts.Now())
		}
	}
	add(aiMoney(l, w, p, when)...)
	used := "$" + money(s.dollars) + " used this month"
	if s.dollars == 0 && s.tokens > 0 {
		used = app.Commas(s.tokens) + " tokens used this month"
	}
	add(l.dim.Render(used + ", in all workspaces"))
	if len(out) > h { // a small window: the limits matter more than the empty lines
		out = slices.DeleteFunc(out, func(row string) bool { return row == "" })
	}
	add("")
	return append(out, wrap("Your key stays on this computer. A separate key with its own limit is safest.", w, l.dim)...)
}

// sameCase loads the open workspace again, because whether there is an AI decides
// what its screen shows.
func (m *Model) sameCase() tea.Cmd {
	if m.work == nil {
		return nil
	}
	return m.work.reload(m)
}
