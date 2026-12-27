package export

import (
	"bytes"
	"strconv"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"
)

const (
	margin = 20.0
	pageW  = 210.0
	pageH  = 297.0
	full   = pageW - 2*margin
	bottom = pageH - margin
)

type page struct{ *fpdf.Fpdf }

// PDF writes a report as a PDF. It has no links, scripts or forms. The same
// report at the same time gives the same file.
func PDF(d Doc, now time.Time) ([]byte, error) {
	p := page{fpdf.New("P", "mm", "A4", "")}
	p.AddUTF8FontFromBytes("noto", "", regular)
	p.AddUTF8FontFromBytes("noto", "B", bold)
	p.SetCatalogSort(true)
	p.SetCreationDate(now.UTC())
	p.SetModificationDate(now.UTC())
	p.SetProducer("Rogue", true)
	p.SetLang("en")
	p.SetMargins(margin, margin, margin)
	p.SetAutoPageBreak(false, 0)
	p.SetFooterFunc(func() {
		p.font("", 8, 110)
		p.SetXY(margin, pageH-12)
		p.CellFormat(full, 5, strconv.Itoa(p.PageNo()), "", 0, "R", false, 0, "")
	})
	p.AddPage()
	for _, x := range d {
		p.block(x)
	}
	var b bytes.Buffer
	err := p.Output(&b)
	return b.Bytes(), err
}

func (p page) font(style string, size float64, grey int) {
	p.SetFont("noto", style, size)
	p.SetTextColor(grey, grey, grey)
}

// room starts a new page if less than h is left.
func (p page) room(h float64) bool {
	if p.GetY()+h <= bottom {
		return false
	}
	p.AddPage()
	return true
}

func (p page) block(x Block) {
	switch x.Kind {
	case Title:
		p.SetTitle(printable(oneLine(x.Text)), true)
		p.font("B", 20, 20)
		p.lines(margin, full, 9, x.Text)
		p.Ln(2)
	case Heading:
		p.Ln(5)
		p.room(30) // a heading does not stand alone at the end of a page
		p.font("B", 14, 20)
		p.lines(margin, full, 7, x.Text)
		p.Ln(2)
	case Smaller:
		p.Ln(3)
		p.room(20)
		p.font("B", 11, 20)
		p.lines(margin, full, 6, x.Text)
		p.Ln(1)
	case Warning:
		p.font("B", 11, 20)
		p.SetTextColor(185, 28, 28)
		p.lines(margin, full, 6, "Warning: "+x.Text)
		p.Ln(3)
	case Text:
		p.font("", 10.5, 20)
		p.lines(margin, full, 5.5, x.Text)
		p.Ln(2.5)
	case List:
		for _, r := range x.Rows {
			p.font("", 10.5, 20)
			p.room(5.5)
			p.SetX(margin)
			p.CellFormat(5, 5.5, "•", "", 0, "L", false, 0, "")
			p.lines(margin+5, full-5, 5.5, r[0])
		}
		p.Ln(2.5)
	case Facts:
		p.table(nil, x.Rows, []float64{30, full - 30})
	case Table:
		p.font("", 9, 20)
		p.table(x.Head, x.Rows, p.columns(x))
	}
}

// lines writes text in a column, and goes on on the next page.
func (p page) lines(x, w, h float64, text string) {
	for _, l := range p.wrap(printable(text), w) {
		p.room(h)
		p.SetX(x)
		p.CellFormat(w, h, l, "", 1, "L", false, 0, "")
	}
}

// wrap breaks text at spaces, and inside a word only if it is wider than the
// column.
func (p page) wrap(text string, w float64) (out []string) {
	w -= 2 * p.GetCellMargin()
	for line := range strings.SplitSeq(text, "\n") {
		now := ""
		for word := range strings.SplitSeq(line, " ") {
			if next := strings.TrimPrefix(now+" "+word, " "); p.GetStringWidth(next) <= w {
				now = next
				continue
			}
			if now != "" {
				out = append(out, now)
			}
			now = word
			for p.GetStringWidth(now) > w {
				n := p.fits(now, w)
				out = append(out, now[:n])
				now = now[n:]
			}
		}
		out = append(out, now)
	}
	return out
}

// fits is how many bytes of a word are not wider than w, and at least one
// character.
func (p page) fits(word string, w float64) int {
	width, n := 0.0, 0
	for i, r := range word {
		c := string(r)
		if width += p.GetStringWidth(c); width > w-0.1 && i > 0 {
			return i
		}
		n = i + len(c)
	}
	return n
}

// columns gives each column what it needs, and shares the rest between those
// that need more.
func (p page) columns(x Block) []float64 {
	out := make([]float64, len(x.Head))
	for _, r := range append([][]string{x.Head}, x.Rows...) {
		for i, c := range r {
			if len(c) > 200 {
				c = c[:200] // it is wider than a page anyway
			}
			out[i] = max(out[i], p.GetStringWidth(printable(oneLine(c)))+4)
		}
	}
	left, open := full, len(out)
	fixed := make([]bool, len(out))
	for again := true; again && open > 0; {
		again = false
		for i, w := range out {
			if !fixed[i] && w <= left/float64(open) {
				fixed[i], again = true, true
				left -= w
				open--
			}
		}
	}
	if open == 0 {
		out[len(out)-1] += left
	}
	for i := range out {
		if !fixed[i] {
			out[i] = left / float64(open)
		}
	}
	return out
}

func (p page) table(head []string, rows [][]string, size []float64) {
	const h = 4.8
	draw := func(cells []string, style string, grey int) {
		p.font(style, 9, grey)
		parts, high := make([][]string, len(cells)), 0
		for i, c := range cells {
			parts[i] = p.wrap(printable(strings.ReplaceAll(c, "\n", " ")), size[i])
			high = max(high, len(parts[i]))
		}
		for y := range high {
			p.room(h)
			x := margin
			for i := range cells {
				if y < len(parts[i]) {
					p.SetX(x)
					p.CellFormat(size[i], h, parts[i][y], "", 0, "L", false, 0, "")
				}
				x += size[i]
			}
			p.Ln(h)
		}
	}
	if head != nil {
		p.room(4 * h)
		draw(head, "B", 90)
	}
	for _, r := range rows {
		p.SetDrawColor(225, 225, 228)
		if p.GetY()+h > bottom {
			p.AddPage()
			if head != nil {
				draw(head, "B", 90)
			}
		}
		p.Line(margin, p.GetY(), pageW-margin, p.GetY())
		draw(r, "", 20)
	}
	p.Ln(3)
}
