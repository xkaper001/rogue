package app

import (
	"strings"
	"unicode/utf8"
)

// Everything here is written by targets and tools. It is never changed, only
// broken into lines: a layout holds the same characters as the original, except
// for the space between its parts.

const (
	maxDepth   = 64      // deeper, the space at the start leaves no room for text
	maxLaid    = 256_000 // bytes on one line
	maxPieces  = 500_000 // of all lines together
	laidIndent = 2
)

// PartKind says what a part of a laid out line is.
type PartKind uint8

// The kinds of parts.
const (
	SignPart  PartKind = iota // brackets, quotes and what else holds the rest together
	NamePart                  // an element or a field
	FieldPart                 // an attribute
	ValuePart
	NotePart // a comment, or what only a program needs
)

// Part is a piece of a line. It ends at a byte of the line, and the next one
// begins there.
type Part struct {
	End  int
	Kind PartKind
}

// LaidLine is one line of a document that was laid out.
type LaidLine struct {
	Indent int
	Text   string // without the indent. Hidden characters are visible in it
	Parts  []Part
}

// String is the line as it stands on the screen.
func (l LaidLine) String() string { return strings.Repeat(" ", l.Indent) + l.Text }

// layOut breaks XML or JSON into lines. It returns nil for anything else, for
// what is not whole, and for what is too large or too deep: then the text is
// shown as it is.
func layOut(text string) []LaidLine {
	body := strings.TrimSpace(text)
	if body == "" || !utf8.ValidString(body) {
		return nil
	}
	var p page
	switch body[0] {
	case '<':
		p.xml(body)
	case '{', '[':
		p.json(body)
	default:
		return nil
	}
	if p.bad || p.same(body) {
		return nil
	}
	return p.lines
}

// page collects the lines of a layout.
type page struct {
	lines  []LaidLine
	depth  int
	parts  []Part
	now    strings.Builder
	pieces int
	bad    bool // it cannot be laid out
}

// put adds text to the line. A line break in it begins a new one.
func (p *page) put(kind PartKind, text string) {
	for {
		line, rest, more := strings.Cut(text, "\n")
		if more {
			line = strings.TrimSuffix(line, "\r")
		}
		p.add(kind, line)
		if !more || p.bad {
			return
		}
		p.end()
		text = rest
	}
}

func (p *page) add(kind PartKind, text string) {
	if text == "" {
		return
	}
	p.now.WriteString(visible(text))
	if n := len(p.parts); n > 0 && p.parts[n-1].Kind == kind {
		p.parts[n-1].End = p.now.Len()
		return
	}
	p.parts = append(p.parts, Part{p.now.Len(), kind})
	if p.pieces++; p.pieces > maxPieces || p.now.Len() > maxLaid {
		p.bad = true
	}
}

// end finishes the line. The next one begins at the depth of now.
func (p *page) end() {
	if p.now.Len() > maxLaid || len(p.lines) >= maxReaderLines || p.depth > maxDepth {
		p.bad = true
		return
	}
	p.lines = append(p.lines, LaidLine{Indent: p.depth * laidIndent, Text: p.now.String(), Parts: p.parts})
	p.now.Reset()
	p.parts = nil
}

// visible writes hidden characters as codes. A tab is as wide as in the original
// view.
func visible(s string) string {
	if !strings.ContainsFunc(s, hidden) {
		return s
	}
	return Escape(strings.ReplaceAll(s, "\t", "    "))
}

// same reports whether the document was laid out like this already.
func (p *page) same(body string) bool {
	i := 0
	for line := range strings.SplitSeq(body, "\n") {
		if i >= len(p.lines) || strings.TrimSuffix(line, "\r") != p.lines[i].String() {
			return false
		}
		i++
	}
	return i == len(p.lines)
}
