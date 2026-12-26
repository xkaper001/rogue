package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"
)

// reader shows a long text over the screen. It may also ask something about it.
type reader struct {
	title, help string
	text        string
	keys        []hint
	on          func(m *Model, key string) (cmd tea.Cmd, used bool)
	since       time.Time

	rows     []string // the text, broken for the width below
	brokenAt int
	top      int
	page     int
}

func (m *Model) read(r reader) tea.Cmd {
	r.since = m.opts.Now()
	m.push(&r)
	return nil
}

func (r *reader) typing() bool { return false }
func (r *reader) width() int   { return 110 }

func (r *reader) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "esc" {
		m.pop()
		return nil
	}
	if r.on != nil && !tooEarly(m, r.since) {
		if cmd, used := r.on(m, k.String()); used {
			return cmd
		}
	}
	r.top = max(0, min(scrollBy(k, r.top), len(r.rows)-r.page))
	return nil
}

func (r *reader) draw(m *Model, w int) []string {
	l := m.look
	out := wrap(r.title, w, l.bold)
	if r.help != "" {
		out = append(out, wrap(r.help, w, l.dim)...)
	}
	out = append(out, l.rule(w))
	if r.brokenAt != w {
		r.rows, r.brokenAt = wrap(r.text, w, l.plain), w
	}
	r.page = max(3, m.h-9-len(out))
	r.top = max(0, min(r.top, len(r.rows)-r.page))
	end := min(len(r.rows), r.top+r.page)
	out = append(out, r.rows[r.top:end]...)
	if len(r.rows) > r.page {
		out = append(out, l.attention.Render("lines "+itoa(r.top+1)+"–"+itoa(end)+" of "+itoa(len(r.rows))))
	}
	keys := r.keys
	if len(r.rows) > r.page {
		keys = append(keys[:len(keys):len(keys)], hint{"↑↓", "scroll"})
	}
	return append(out, l.rule(w), l.hints(w, keys, []hint{{"esc", "close"}}))
}
