package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

// filter narrows a list while the operator types.
type filter struct {
	on    bool
	field *field
}

func (f *filter) start(l look) { f.on, f.field = true, newField(l, "", "") }

func (f *filter) clear() { f.on, f.field = false, nil }

func (f *filter) text() string {
	if f.field == nil {
		return ""
	}
	return f.field.value()
}

func (f *filter) match(texts ...string) bool {
	want := strings.ToLower(f.text())
	return want == "" || strings.Contains(strings.ToLower(strings.Join(texts, "\n")), want)
}

func (f *filter) key(k tea.KeyPressMsg) {
	switch k.String() {
	case "esc":
		f.clear()
	case "enter", "up", "down":
		if f.on = false; f.text() == "" {
			f.clear()
		}
	default:
		f.field.key(k)
	}
}

func (f *filter) draw(l look, w int, right string) string {
	switch {
	case f.on:
		return l.key.Render("/ ") + f.field.line(w-2)
	case f.text() != "":
		return paint(w, nil, span{"/ ", l.key}, span{f.text(), l.plain}, span{"  esc clears", l.dim})
	}
	return ends(w, nil, []span{{"/ ", l.key}, {"filter", l.dim}}, []span{{right, l.dim}})
}
