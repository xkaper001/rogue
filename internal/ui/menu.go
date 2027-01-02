package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// menu is a popup with a few answers.
type menu struct {
	title, help string
	items       []menuItem
	at          int
	since       time.Time
	closed      func(*Model) tea.Cmd // what follows if nothing is chosen
}

type menuItem struct {
	label, help string
	then        func(*Model) tea.Cmd
}

// style sets a name apart from the help under it.
func (x menuItem) style(l look) lipgloss.Style {
	if x.help == "" {
		return l.plain
	}
	return l.bold
}

func (p *menu) typing() bool { return false }
func (p *menu) width() int   { return 70 }

func (p *menu) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if at, ok := move(k, p.at, len(p.items)); ok {
		p.at = at
		return nil
	}
	switch k.String() {
	case "esc":
		if m.pop(); p.closed != nil {
			return p.closed(m)
		}
	case "enter":
		if tooEarly(m, p.since) {
			return nil
		}
		m.pop()
		return p.items[p.at].then(m)
	}
	return nil
}

func (p *menu) draw(m *Model, w int) []string {
	l := m.look
	out := wrap(p.title, w, l.bold)
	if p.help != "" {
		out = append(out, wrap(p.help, w, l.dim)...)
	}
	out = append(out, "")
	for i, x := range p.items {
		out = append(out, l.row(w, i == p.at, []span{{x.label, x.style(l)}}, nil))
		if x.help != "" {
			out = append(out, l.under(w, i == p.at, x.help))
		}
	}
	return append(out, "", l.hints(w, []hint{{"enter", "choose"}, {"↑↓", "move"}}, []hint{{"esc", "close"}}))
}
