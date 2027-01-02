package ui

import (
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// span is a piece of text in one style. Its text may come from a target, so it
// is made safe when it is drawn.
type span struct {
	text  string
	style lipgloss.Style
}

func width(spans []span) (n int) {
	for _, s := range spans {
		n += cellWidth(app.Escape(s.text))
	}
	return n
}

// paint draws spans in exactly w cells. Text that does not fit ends in "…".
func paint(w int, bg *lipgloss.Style, spans ...span) string {
	var b strings.Builder
	left := w
	for i, s := range spans {
		t := app.Escape(s.text)
		n := cellWidth(t)
		if more := n == left && width(spans[i+1:]) > 0; n > left || more {
			t = cut(t+" ", left, "…")
			n = cellWidth(t)
		}
		st := s.style
		if bg != nil {
			st = st.Background(bg.GetBackground())
		}
		b.WriteString(st.Render(t))
		if left -= n; left <= 0 {
			break
		}
	}
	if left > 0 {
		pad := lipgloss.NewStyle()
		if bg != nil {
			pad = *bg
		}
		b.WriteString(pad.Render(strings.Repeat(" ", left)))
	}
	return b.String()
}

// ends draws one line with text on the left and on the right. The left gives
// way first.
func ends(w int, bg *lipgloss.Style, left, right []span) string {
	r := min(width(right), w)
	if r == 0 {
		return paint(w, bg, left...)
	}
	l := max(0, w-r-1)
	out := paint(l, bg, left...)
	return out + paint(w-l, bg, append([]span{{spaces(w - l - r), lipgloss.NewStyle()}}, right...)...)
}

// row is one line of a list. The chosen one has a mark and a stamp on its name, so
// that it never depends on colour alone. The others are grey.
func (l look) row(w int, chosen bool, left, right []span) string {
	return l.rowIn(w, chosen, true, left, right)
}

// rowIn is a row of a pane that may not have the keys. The chosen one then keeps
// its mark and has no stamp.
func (l look) rowIn(w int, chosen, keys bool, left, right []span) string {
	from, to, mark := l.plain, l.dim, span{"  ", l.plain}
	if chosen {
		from, to, mark = l.dim, l.plain, span{"› ", l.key}
	}
	recolour := func(spans []span) []span {
		out := make([]span, len(spans))
		for i, s := range spans {
			if s.style.GetForeground() == from.GetForeground() && !s.style.GetBold() {
				s.style = s.style.Foreground(to.GetForeground())
			}
			out[i] = s
		}
		return out
	}
	edge := span{" ", l.plain}
	all := append([]span{edge, mark}, recolour(left)...)
	right = append(recolour(right), edge)
	if chosen && keys {
		all = append(all[:1:1], l.stampName(append([]span{mark}, left...), w-2-width(right))...)
		all = recolour(all)
	}
	return ends(w, nil, all, right)
}

// column is one column of a table. A width of 0 takes what is left.
type column struct{ width int }

// cells lays spans out in columns.
func cells(w int, cols []column, texts ...span) []span {
	rest := w
	for _, c := range cols {
		rest -= c.width
	}
	var out []span
	for i, c := range cols {
		n := c.width
		if n == 0 {
			n = max(0, rest)
		}
		s := span{style: lipgloss.NewStyle()}
		if i < len(texts) {
			s = texts[i]
		}
		t := app.Escape(s.text)
		if cellWidth(t) > n-1 {
			t = cut(t, max(0, n-1), "…")
		}
		s.text = t + spaces(n-cellWidth(t))
		out = append(out, s)
	}
	return out
}

// rule is the empty line between two parts. It has a colour that nobody sees, so
// that fit can tell it from a line that only has nothing on it.
func (l look) rule(w int) string { return l.line.Render(spaces(w)) }

// stroke is a line that shows, for where there is no room for space.
func (l look) stroke(w int) string { return l.line.Render(strings.Repeat("─", max(0, w))) }

// block makes text exactly w wide and h high.
func block(rows []string, w, h int) []string {
	out := make([]string, 0, h)
	for _, r := range rows {
		if len(out) == h {
			break
		}
		if n := cellWidth(r); n > w {
			r = cut(r, w, "…")
		} else {
			r += strings.Repeat(" ", w-n)
		}
		out = append(out, r)
	}
	for len(out) < h {
		out = append(out, strings.Repeat(" ", w))
	}
	return out
}

// inset adds empty cells left and right.
func inset(rows []string, n int) []string {
	out := make([]string, len(rows))
	pad := strings.Repeat(" ", n)
	for i, r := range rows {
		out[i] = pad + r + pad
	}
	return out
}

// wrap breaks text over several lines.
func wrap(s string, w int, st lipgloss.Style) []string {
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		for part := range strings.SplitSeq(lipgloss.Wrap(app.Escape(line), max(1, w), ""), "\n") {
			out = append(out, st.Render(part))
		}
	}
	return out
}

// hint is a key and what it does.
type hint struct{ key, does string }

// hints draws keys along a line. Keys that do not fit are left out, last first,
// but the right side always stays.
// wrapCommand breaks a command only at spaces, so that an option stays whole. A
// word longer than a line continues on the next one.
func wrapCommand(command string, w int, st lipgloss.Style) []string {
	var out []string
	line := ""
	for _, word := range strings.SplitAfter(codes(command), " ") {
		if line != "" && cellWidth(line+strings.TrimRight(word, " ")) > w {
			out, line = append(out, st.Render(strings.TrimRight(line, " "))), ""
		}
		line += word
		for cellWidth(line) > w && strings.TrimRight(line, " ") != line[:min(w, len(line))] {
			out, line = append(out, st.Render(line[:w])), line[w:]
		}
	}
	return append(out, st.Render(strings.TrimRight(line, " ")))
}

func (l look) hints(w int, left, right []hint) string {
	draw := func(hs []hint) (out []span) {
		for i, h := range hs {
			if i > 0 {
				out = append(out, span{"   ", l.dim})
			}
			out = append(out, span{h.key, l.key}, span{" " + h.does, l.dim})
		}
		return out
	}
	gap := min(3, 3*len(right))
	for len(left) > 1 && width(draw(left))+width(draw(right))+gap > w {
		left = left[:len(left)-1]
	}
	for len(right) > 1 && width(draw(left))+width(draw(right))+gap > w {
		right = right[1:]
	}
	return ends(w, nil, draw(left), draw(right))
}

// header is the top line, with an empty one under it. Tabs stand at its right end,
// with their lines below.
func (l look) header(w int, emoji bool, left, right []span, tabs ...tab) []string {
	mark := "💀 ROGUE"
	if !emoji {
		mark = "◉ ROGUE"
	}
	line := append([]span{{mark, l.mark}, {"  ", l.plain}}, left...)
	if len(tabs) == 0 {
		return []string{"  " + ends(w-4, nil, line, right) + "  ", l.rule(w)}
	}
	names, under := l.tabRow(tabs)
	if len(right) > 0 {
		names = append(append([]span{}, right...), append([]span{{"   ", l.dim}}, names...)...)
	}
	return []string{"  " + ends(w-4, nil, line, names) + "  ", "  " + ends(w-4, nil, nil, under) + "  "}
}

func (l look) footer(w int, left, right []hint) []string {
	return []string{l.rule(w), "  " + l.hints(w-4, left, right) + "  "}
}

// popup draws a flat box over a dimmed screen.
func (l look) popup(base string, w, h, boxW int, rows []string) string {
	boxW = min(boxW, w-2)
	inner := boxW - 6
	if most := h - 4; len(rows) > most {
		rows = rows[:most]
	}
	box := strings.Join(l.flatBox(block(rows, inner, len(rows)), 3, lipgloss.Color(raised)), "\n")
	dim := lipgloss.NewStyle().Foreground(lipgloss.Color("#52525b"))
	var back []string
	for r := range strings.SplitSeq(base, "\n") {
		back = append(back, dim.Render(unstyled(r)))
	}
	at := middle(w, h, lipgloss.Width(box), lipgloss.Height(box))
	return lipgloss.NewCompositor(lipgloss.NewLayer(strings.Join(back, "\n")), lipgloss.NewLayer(box).X(at.X).Y(at.Y).Z(1)).Render()
}

// under is a second line that belongs to a row.
func (l look) under(w int, chosen bool, text string) string {
	st := l.dim
	if chosen {
		st = l.plain
	}
	return paint(w, nil, span{"   " + text, st})
}
