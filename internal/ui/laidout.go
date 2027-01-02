package ui

import (
	"slices"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// The views of evidence, by the names on their tabs.
const (
	readerView   = "Reader"
	laidView     = "Laid out"
	originalView = "Original"
	aiView       = "What the AI sees"
)

// views are the tabs. There is one for the layout only if there is a layout.
func (e *evidence) views() []string {
	if e.hasLaid {
		return []string{readerView, laidView, originalView, aiView}
	}
	return []string{readerView, originalView, aiView}
}

// view is the one on the screen. Until the operator chooses, that is the one that
// is easiest to read.
func (e *evidence) view() string {
	switch {
	case e.wanted == "" && e.hasLaid && !e.parsed, e.wanted == laidView && e.hasLaid:
		return laidView
	case e.wanted == "" || e.wanted == laidView:
		return readerView
	}
	return e.wanted
}

// turn goes to the next view, or the one before.
func (e *evidence) turn(by int) {
	all := e.views()
	e.wanted = all[(slices.Index(all, e.view())+by+len(all))%len(all)]
	e.line, e.scroll, e.row, e.skip = 0, 0, 0, 0
}

func (e *evidence) count() int {
	switch e.view() {
	case laidView:
		return len(e.doc.Laid)
	case originalView:
		return len(e.doc.Original)
	case aiView:
		return len(e.sent)
	}
	return len(e.doc.Reader)
}

func (e *evidence) lineAt(i int) string {
	switch e.view() {
	case laidView:
		return e.doc.Laid[i].Text
	case originalView:
		return e.doc.Original[i]
	case aiView:
		return e.sent[i]
	}
	return e.doc.Reader[i]
}

// broken says where the rows of each long line end, for one width of the screen.
type broken struct {
	width int
	ends  map[int][]int
}

// rows is where each row of a laid out line ends.
func (e *evidence) rows(i int) []int {
	if ends, ok := e.broken.ends[i]; ok {
		return ends
	}
	l, w := e.doc.Laid[i], e.broken.width
	ends := breakLine(l.Text, w-e.indent(l, 0), w-e.indent(l, 1))
	if e.broken.ends == nil {
		e.broken.ends = map[int][]int{}
	}
	e.broken.ends[i] = ends
	return ends
}

// indent is the space before a row. Rows after the first go a little further in,
// but at least half of the width is for text.
func (e *evidence) indent(l app.LaidLine, row int) int {
	n := l.Indent
	if row > 0 {
		n += 4
	}
	return min(n, e.broken.width/2)
}

// breakLine cuts text into rows and returns where each ends. Nothing is lost: a
// space at the end of a row stays there.
func breakLine(text string, first, rest int) (ends []int) {
	from, w := 0, max(1, first)
	for from < len(text) {
		n := fitting(text[from:], w)
		if from+n < len(text) {
			if space := strings.LastIndexByte(text[from:from+n], ' ') + 1; space > n/2 {
				n = space
			}
		}
		from += n
		ends, w = append(ends, from), max(1, rest)
	}
	if ends == nil {
		return []int{0}
	}
	return ends
}

// fitting is how many bytes of s fit in w cells, and at least one character.
func fitting(s string, w int) int {
	plain := 0
	for plain < len(s) && plain <= w && s[plain] < 0x80 {
		plain++
	}
	if plain > w {
		return w
	}
	if plain == len(s) {
		return plain
	}
	n := max(0, plain-1) // the next character may belong to this one
	for i, r := range s[n:] {
		if end := n + i + len(string(r)); cellWidth(s[:end]) > w {
			if n+i == 0 {
				return end // it fits nowhere, so it stands alone
			}
			return n + i
		}
	}
	return len(s)
}

// place is a row of a line.
type place struct{ line, row int }

func (p place) before(q place) bool { return p.line < q.line || p.line == q.line && p.row < q.row }

// back goes so many rows up, as far as there are any.
func (e *evidence) back(p place, n int) place {
	for n > p.row {
		if p.line == 0 {
			return place{}
		}
		n -= p.row + 1
		p.line--
		p.row = len(e.rows(p.line)) - 1
	}
	p.row -= n
	return p
}

// follow scrolls so that the marked line is on the screen, or the marked row of a
// line that is taller than that. It moves no more than it has to.
func (e *evidence) follow() place {
	rows := len(e.rows(e.line))
	e.row = min(e.row, rows-1)
	from, to := place{e.line, 0}, place{e.line, rows - 1}
	if rows > e.room {
		from.row, to.row = e.row, e.row
	}
	last := len(e.doc.Laid) - 1
	top := place{min(e.scroll, last), e.skip}
	top.row = min(top.row, len(e.rows(top.line))-1)
	if from.before(top) {
		top = from
	}
	if low := e.back(to, e.room-1); top.before(low) {
		top = low
	}
	if end := e.back(place{last, len(e.rows(last)) - 1}, e.room-1); end.before(top) {
		top = end
	}
	e.scroll, e.skip = top.line, top.row
	return top
}

// steps is how far a key moves.
func steps(k tea.KeyPressMsg) int {
	at, _ := move(k, 1000, 2000)
	return at - 1000
}

// within moves inside a line that is taller than the screen. It reports false if
// the key leads out of it.
func (e *evidence) within(by int) bool {
	if e.view() != laidView || e.line >= len(e.doc.Laid) || e.broken.width == 0 {
		return false
	}
	rows := len(e.rows(e.line))
	to := max(0, min(e.row+by, rows-1))
	if rows <= e.room || to == e.row {
		return false
	}
	e.row = to
	return true
}

// drawLaid draws the lines that fit, with a colour for each kind of part. It
// returns the last line it drew as well.
func (e *evidence) drawLaid(l look, w, room int, want string) (out []string, last int) {
	digits := len(itoa(len(e.doc.Laid)))
	if width := max(1, w-digits-2); width != e.broken.width {
		e.broken = broken{width: width}
	}
	e.room = room
	p := e.follow()
	for len(out) < room && p.line < len(e.doc.Laid) {
		line, ends := e.doc.Laid[p.line], e.rows(p.line)
		number := itoa(p.line + 1)
		if p.row > 0 {
			number = ""
		}
		mark := span{" " + spaces(digits-len(number)) + number + " ", l.dim}
		if e.inText && p.line == e.line && (p.row == 0 && len(ends) <= room || p.row == e.row && len(ends) > room) {
			mark = span{"›" + mark.text[1:], l.key}
		}
		from := 0
		if p.row > 0 {
			from = ends[p.row-1]
		}
		spans := append([]span{mark, {spaces(e.indent(line, p.row)), l.plain}}, l.laidSpans(line, from, ends[p.row], want)...)
		out = append(out, exactly(w, spans))
		last = p.line
		if p.row++; p.row == len(ends) {
			p = place{line: p.line + 1}
		}
	}
	return out, last
}

// exactly is paint, also for characters that take another width once they are cut
// apart.
func exactly(w int, spans []span) string {
	row := paint(w, nil, spans...)
	if cellWidth(row) == w {
		return row
	}
	text := ""
	for _, s := range spans {
		text += s.text
	}
	return paint(w, nil, span{text, lipgloss.NewStyle()})
}

func (l look) laidStyle(k app.PartKind) lipgloss.Style {
	switch k {
	case app.NamePart:
		return lipgloss.NewStyle().Foreground(lipgloss.Color(l.Soft))
	case app.FieldPart:
		return l.info
	case app.ValuePart:
		return l.plain
	}
	return l.dim
}

// laidSpans is a piece of a line in its colours, with what was searched for
// marked.
func (l look) laidSpans(line app.LaidLine, from, to int, want string) (out []span) {
	hits := hitsIn(line.Text, from, to, want)
	hit := l.plain.Background(l.attention.GetForeground()).Foreground(l.line.GetForeground())
	start := 0
	for _, p := range line.Parts {
		a, b := max(from, start), min(to, p.End)
		start = p.End
		for a < b {
			end, st := b, l.laidStyle(p.Kind)
			for _, h := range hits {
				switch {
				case a >= h[0] && a < h[1]:
					end, st = min(end, h[1]), hit
				case a < h[0]:
					end = min(end, h[0])
				}
			}
			out = append(out, span{line.Text[a:end], st})
			a = end
		}
	}
	return out
}

// hitsIn finds what was searched for in a piece of a line, also where it begins or
// ends in the row beside it.
func hitsIn(text string, from, to int, want string) (out [][2]int) {
	if want == "" {
		return nil
	}
	from, to = max(0, from-len(want)), min(len(text), to+len(want))
	for from > 0 && !utf8.RuneStart(text[from]) {
		from--
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to++
	}
	lower := strings.ToLower(text[from:to])
	if len(lower) != to-from { // the places would not fit the text
		return nil
	}
	for at := 0; ; {
		i := strings.Index(lower[at:], want)
		if i < 0 {
			return out
		}
		at += i + len(want)
		out = append(out, [2]int{from + at - len(want), from + at})
	}
}

// toHit marks the row of a tall line that holds what was searched for.
func (e *evidence) toHit() {
	e.row = 0
	if e.view() != laidView || e.broken.width == 0 || e.line >= len(e.doc.Laid) {
		return
	}
	at := strings.Index(strings.ToLower(e.lineAt(e.line)), strings.ToLower(e.find.text()))
	for i, end := range e.rows(e.line) {
		if at < end {
			e.row = i
			return
		}
	}
}

// saved says how what is shown differs from the file.
func (e *evidence) saved(l look, incomplete bool) []span {
	view := e.view()
	switch {
	case view == aiView && e.sent == nil:
		return []span{{"Working it out…", l.dim}}
	case view == aiView:
		return []span{{"Word for word what the AI gets, if you share it", l.dim}}
	case e.doc.Cut:
		return []span{{"! Only the first part is shown. The saved file has all of it", l.attention}}
	case e.doc.Hidden && view == laidView:
		return []span{{"! Laid out, and a password is hidden. The saved original has it", l.attention}}
	case e.doc.Hidden:
		return []span{{"! A password is hidden here. The saved original has it", l.attention}}
	case incomplete:
		return []span{{"! Incomplete: this action was stopped or cut off", l.attention}}
	case view == laidView:
		return []span{{"Only the layout was changed", l.dim}}
	}
	return []span{{"✓ ", l.good}, {"Original saved and unchanged", l.dim}}
}
