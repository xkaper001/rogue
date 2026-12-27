package ui

// fit draws the screen in m.h lines, without what the settings leave out: the
// lines that only separate, and the keys along the bottom. The content gets their
// room. One line always stays at the bottom, because messages cover it.
func (m *Model) fit() []string {
	rule := m.look.rule(m.w)
	want := func(rows []string) (drop []int) {
		last := len(rows) - 1
		foot := rows[last-1] == rule
		if m.prefs.Compact && rows[1] == rule {
			drop = append(drop, 1)
		}
		if foot && m.prefs.Compact && !m.prefs.NoHints {
			drop = append(drop, last-1)
		}
		if foot && m.prefs.NoHints {
			drop = append(drop, last)
		}
		return drop
	}
	rows := block(m.screen.draw(m, m.w, m.h), m.w, m.h)
	n := len(want(rows))
	if n == 0 {
		return rows
	}
	rows = block(m.screen.draw(m, m.w, m.h+n), m.w, m.h+n)
	drop, out := want(rows), rows[:0:0]
	for i, r := range rows {
		if len(drop) > 0 && drop[0] == i {
			drop = drop[1:]
			continue
		}
		out = append(out, r)
	}
	return block(out, m.w, m.h)
}

// bottom is the line that a message may cover.
func (m *Model) bottom() int {
	if m.prefs.Compact || m.prefs.NoHints {
		return m.h - 1
	}
	return m.h - 2
}
