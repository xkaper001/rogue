package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"
)

// settle is how long a question ignores keys, so that it never takes one that
// was typed for something else.
const settle = 300 * time.Millisecond

// question asks for a yes or no. No is the default.
type question struct {
	title, help string
	yes, no     string
	then        func(*Model) tea.Cmd
	or          func(*Model) tea.Cmd // what a no does, if it does anything
	quit        bool                 // it asks about leaving
	since       time.Time
	onYes       bool
}

func (q *question) typing() bool { return false }
func (q *question) width() int   { return 66 }

func (q *question) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if tooEarly(m, q.since) {
		return nil
	}
	switch k.String() {
	case "esc":
		m.pop()
	case "n":
		m.pop()
		return q.refused(m)
	case "left", "right", "tab", "shift+tab", "up", "down":
		q.onYes = !q.onYes
	case "y":
		m.pop()
		return q.then(m)
	case "enter":
		m.pop()
		if q.onYes {
			return q.then(m)
		}
		return q.refused(m)
	}
	return nil
}

func (q *question) refused(m *Model) tea.Cmd {
	if q.or == nil {
		return nil
	}
	return q.or(m)
}

func tooEarly(m *Model, since time.Time) bool { return m.opts.Now().Sub(since) < settle }

// ask shows a question.
func (m *Model) ask(q question) tea.Cmd {
	q.since = m.opts.Now()
	if q.yes == "" {
		q.yes = "Yes"
	}
	if q.no == "" {
		q.no = "No"
	}
	m.push(&q)
	return nil
}

func (q *question) draw(m *Model, w int) []string {
	l := m.look
	rows := wrap(q.title, w, l.bold)
	if q.help != "" {
		rows = append(rows, wrap(q.help, w, l.dim)...)
	}
	button := func(words string, on bool) []span {
		if on {
			return []span{{"›", l.key}, l.stamp(words)}
		}
		return []span{{"  " + words + " ", l.dim}}
	}
	return append(rows, "", paint(w, nil, append(append(button(q.no, !q.onYes), span{"  ", l.plain}), button(q.yes, q.onYes)...)...), "",
		l.hints(w, []hint{{"y", "yes"}, {"n", "no"}, {"←→", "choose"}}, []hint{{"esc", "close"}}))
}
