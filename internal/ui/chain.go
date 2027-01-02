package ui

import (
	"strings"

	"github.com/xkaper001/rogue/internal/app"
)

// branch is what else the thing at one place of a path leads to.
type branch struct {
	at    int
	names []string
}

// branches finds the place with the most other ways. Nothing excluded is named.
func branches(d *app.Graph, r app.Route) (most branch) {
	on := map[string]bool{}
	for _, i := range r.Items {
		on[i.ID] = true
	}
	for at, from := range r.Items[:len(r.Items)-1] {
		b := branch{at: at}
		for _, k := range d.Links {
			to := d.Item(k.To)
			if k.From == from.ID && !on[to.ID] && to.State != app.Excluded && to.Column > from.Column {
				name := to.Title
				if to.Column > 1 {
					name += " " + to.Sub
				}
				b.names = append(b.names, name)
			}
		}
		if len(b.names) > len(most.names) {
			most = b
		}
	}
	return most
}

// chain draws the things on the way beside each other with an arrow between them,
// or below each other where there is no room.
func (w *way) chain(l look, d *app.Graph, r app.Route, room int) []string {
	const gap, least = 20, 18
	most := (room - gap*len(r.Steps)) / len(r.Items)
	if most < least {
		out := []string{""}
		for i, x := range r.Items {
			title, sub := l.node(node{GraphItem: x})
			out = append(out, l.row(room, i == w.step+1, append(append(title, span{"  ", l.dim}), sub...), nil))
			if i < len(r.Steps) {
				s := r.Steps[i]
				out = append(out, paint(room, nil, span{"    ↓ " + s.Link + "  ", l.accent}, span{s.Evidence, l.ref}))
			}
		}
		return out
	}
	other := branches(d, r)
	// Above the things stand the words of each link, below them the evidence.
	rows := make([]string, 5)
	add := func(row, size int, spans ...span) { rows[row] += paint(size, nil, spans...) }
	for i, x := range r.Items {
		title, sub := l.node(node{GraphItem: x})
		size := min(most, max(width(title), width(sub))+3)
		name := append([]span{{"  ", l.dim}}, title...)
		if i == w.step+1 {
			name = l.stampName(append([]span{{"› ", l.key}}, title...), size)
		}
		add(1, size)
		add(2, size, name...)
		add(3, size, append([]span{{"  ", l.dim}}, sub...)...)
		if i == len(r.Steps) {
			break
		}
		s := r.Steps[i]
		saved := []span{{s.Evidence, l.ref}}
		if s.Evidence == "" {
			saved = []span{{"no evidence", l.attention}}
		} else if i == w.step { // e opens it
			saved = append(saved, span{" " + l.sign(opens), l.accent})
		}
		size = min(gap, max(cellWidth(s.Link), width(saved))+4)
		up, down, first := " ", " ", "─"
		if i == other.at && len(other.names) > 0 {
			up, first = "│", "┴"
			name := func(row int, corner, text string) {
				rows[row] = spaces(cellWidth(rows[2])) + l.line.Render(corner+"──"+l.sign(arrow)+" ")
				rows[row] += paint(max(0, room-cellWidth(rows[row])), nil, span{text, l.dim})
			}
			name(0, "╭", other.names[0])
			if n := len(other.names) - 1; n > 0 {
				text := other.names[1]
				if n > 1 {
					text += ", and " + itoa(n-1) + " more"
				}
				down, first = "│", "┼"
				name(4, "╰", text)
			}
		}
		add(1, size, span{up + " ", l.line}, span{s.Link, l.dim})
		add(2, size, span{first + strings.Repeat("─", size-3) + l.sign(arrow) + " ", l.accent})
		add(3, size, append([]span{{down + " ", l.line}}, saved...)...)
	}
	out := []string{""}
	for i, row := range rows {
		if row != "" || i > 0 && i < 4 {
			out = append(out, row)
		}
	}
	return out
}
