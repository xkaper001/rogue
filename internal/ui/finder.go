package ui

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// finder is a list with a field above it, for a question with many answers.
// Typing narrows the list. Its last line is always there, for an answer that is
// not in the list. It knows nothing about what it lists.
type finder struct {
	field *field
	items []option
	names []searched
	other option
	first int // the line chosen before, or the last one
	hits  []int
	at    int // a place in hits, or after them for the last line
	top   int
	page  int // how many lines were drawn
}

// searched is the text of a line in small letters.
type searched struct{ name, also string }

func newFinder(items []option, other option, chosen string, in *field) *finder {
	s := &finder{field: in, items: items, other: other, page: 1}
	for _, o := range items {
		s.names = append(s.names, searched{strings.ToLower(o.label), strings.ToLower(o.also)})
	}
	if chosen != "" {
		if s.first = slices.IndexFunc(items, func(o option) bool { return o.value == chosen }); s.first < 0 {
			s.first = len(items)
		}
	}
	s.search()
	return s
}

// search finds the lines that hold every word. The best ones come first, and
// those that are as good keep their order.
func (s *finder) search() {
	typed := strings.TrimSpace(strings.ToLower(s.field.value()))
	words := strings.Fields(typed)
	var groups [3][]int
	for i, n := range s.names {
		if g := n.fits(typed, words); g >= 0 {
			groups[g] = append(groups[g], i)
		}
	}
	s.hits, s.at, s.top = slices.Concat(groups[:]...), 0, 0
	if len(words) == 0 {
		s.at = s.first
	}
}

// fits tells an exact name (0) from one where every word begins a part (1) and
// one that only holds them (2). It is -1 if a word is missing.
func (n searched) fits(typed string, words []string) int {
	if n.name == typed {
		return 0
	}
	group := 1
	for _, w := range words {
		switch {
		case begins(n.name, w) || begins(n.also, w):
		case strings.Contains(n.name, w) || strings.Contains(n.also, w):
			group = 2
		default:
			return -1
		}
	}
	return group
}

// begins reports whether a word stands at the start of a text or of a part of it.
func begins(text, word string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return false
		}
		before, _ := utf8.DecodeLastRuneInString(text[:from+i])
		if from+i == 0 || !unicode.IsLetter(before) && !unicode.IsDigit(before) {
			return true
		}
		_, n := utf8.DecodeRuneInString(text[from+i:])
		from += i + n
	}
}

// chosen is the line that enter takes.
func (s *finder) chosen() option {
	if s.at < len(s.hits) {
		return s.items[s.hits[s.at]]
	}
	return s.other
}

// key moves in the list, or goes into the field.
func (s *finder) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	last := len(s.hits)
	switch k.String() {
	case "up":
		s.at = max(0, s.at-1)
	case "down":
		s.at = min(last, s.at+1)
	case "pgup":
		s.at = max(0, s.at-s.page)
	case "pgdown":
		s.at = min(last, s.at+s.page)
	default:
		before := s.field.raw()
		cmd := m.typed(s.field, k)
		if s.field.raw() != before {
			s.search()
		}
		return cmd
	}
	return nil
}

// clear empties the field. It reports whether there was anything in it.
func (s *finder) clear() bool {
	if s.field.raw() == "" {
		return false
	}
	s.field.set("")
	s.search()
	return true
}

func (s *finder) count() string {
	if s.field.value() == "" {
		return itoa(len(s.items)) + " to choose from"
	}
	return itoa(len(s.hits)) + " of " + itoa(len(s.items))
}

// draw shows the lines that fit in room, then the last one. It is always as
// high for the same room, so that nothing jumps while the operator types.
func (s *finder) draw(l look, w, room int) []string {
	high := min(max(2, len(s.items)), max(2, room-1))
	s.page = high
	s.top = window(s.top, min(s.at, max(0, len(s.hits)-1)), len(s.hits), high)
	var out []string
	for i := s.top; i < min(len(s.hits), s.top+high); i++ {
		o := s.items[s.hits[i]]
		out = append(out, l.row(w, i == s.at, o.left(l), []span{{o.brief(w), l.dim}}))
	}
	if len(s.hits) == 0 {
		out = append(out, l.bold.Render(" Nothing matches"), l.dim.Render(cut(" Try fewer letters, or take what you typed as it is:", w, "…")))
	}
	out = append(out, l.row(w, s.at >= len(s.hits), []span{{s.other.label, l.plain}}, []span{{s.other.right, l.dim}}))
	return block(out, w, high+1)
}

// left is the label, with a warning behind it.
func (o option) left(l look) []span {
	out := []span{{o.label, l.plain}}
	if o.warn != "" {
		out = append(out, span{"  " + o.warn, l.danger})
	}
	return out
}

// brief is what stands on the right, as far as the name leaves room for it.
func (o option) brief(w int) string {
	for _, s := range []string{o.right, o.less} {
		if s != "" && width(o.left(look{}))+cellWidth(s)+6 <= w {
			return s
		}
	}
	return ""
}

// Where a box fits beside the list.
const (
	besideFrom = 96 // cells of the window
	leastBox   = 40
	mostBox    = 52
	leastHigh  = 19 // so that it stays as it is from one line to the next
)

// drawFinder draws the page around it, with what is known about the chosen line
// in a box beside the list, or below the list in a narrow window.
func (f *form) drawFinder(m *Model, p page, w, h int) []string {
	l, s := m.look, f.find
	const gap, least = 2, 3 // least is for the lines below the list
	lw, side := min(76, w-4), 0
	if w >= besideFrom {
		side = min(mostBox, max(leastBox, (w-4)*2/5))
		lw = min(76, w-4-side-gap)
	}
	head := append(asked(l, p, lw), "")
	head = append(head, s.field.box(l, lw, true)...)
	head = append(head, l.dim.Render(" "+s.count()), "")
	chosen := s.chosen()
	var after []string
	if f.err != "" {
		after = wrap(f.err, lw, l.danger)
	} else if f.note != "" {
		after = wrap(f.note, lw, l.attention)
	}
	if side == 0 && len(after) == 0 {
		after = p.brief(chosen.value, lw)
		if name := chosen.label; chosen.value != "" && cellWidth(name)+4 > lw {
			after = append(wrap(name, lw, l.bold), after...)
		}
	}
	list := s.draw(l, lw, h-4-len(head)-1-max(least, len(after)))
	body := append(append(head, list...), "")
	high := len(body) + least
	body = append(body, after...)
	if f.saved && f.err == "" && len(body)+2 < h-4 {
		body = append(body, "", savedLine(l))
	}
	at := middle(w, h-4, lw, high)
	if side > 0 {
		box := l.panel(p.facts(chosen.value, side-4), side, min(h-4, max(leastHigh, len(body))))
		body = columns(body, box, lw, gap, side)
		at = middle(w, h-4, lw+gap+side, max(high, len(body)))
	}
	rows := append(m.head(w, nil, f.stepLine(l, p, w)), block(nil, w, at.Y)...)
	rows = append(rows, inset(body, at.X)...)
	back := hint{"esc", "back"}
	if s.field.raw() != "" {
		back.does = "clear"
	}
	return append(block(rows, w, h-2), l.footer(w, []hint{{"enter", "save and continue"}, {"↑↓", "choose"}}, []hint{back})...)
}

// panel draws lines in a box of exactly this size. If they do not all fit, the
// last line says so.
func (l look) panel(rows []string, w, h int) []string {
	inner := max(1, h-2)
	if len(rows) > inner {
		rows = append(slices.Clone(rows[:inner-1]), l.dim.Render("…"))
	}
	return strings.Split(lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#71717a")).
		Render(strings.Join(inset(block(rows, w-4, inner), 1), "\n")), "\n")
}

// columns puts one block beside another.
func columns(left, right []string, lw, gap, rw int) []string {
	n := max(len(left), len(right))
	left, right = block(left, lw, n), block(right, rw, n)
	for i := range left {
		left[i] += spaces(gap) + right[i]
	}
	return left
}
