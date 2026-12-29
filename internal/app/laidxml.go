package app

import (
	"encoding/xml"
	"io"
	"strings"
)

// xmlToken is a piece of an XML document, as it is written.
type xmlToken struct {
	kind byte // '<' start, '>' end, 'x' text, '!' anything else
	raw  string
}

// xml lays out one whole document. The parser only says where each piece ends.
// It loads nothing, and what it makes of an entity or a value is never used.
func (p *page) xml(body string) {
	list, ok := tokens(body)
	if !ok {
		p.bad = true
		return
	}
	for i := 0; i < len(list) && !p.bad; i++ {
		t := list[i]
		switch t.kind {
		case '<':
			p.tag(t.raw)
			if strings.HasSuffix(t.raw, "/>") {
				break
			}
			if n := leaf(list[i+1:]); n > 0 { // <a>text</a> stays on its line
				for _, x := range list[i+1 : i+n] {
					p.words(x.raw)
				}
				p.tag(list[i+n].raw)
				i += n
			} else {
				p.end()
				p.depth++
				continue
			}
		case '>':
			p.depth--
			p.tag(t.raw)
		case 'x':
			raw := trimLines(t.raw)
			if raw == "" {
				continue
			}
			p.words(raw)
		default:
			p.put(NotePart, t.raw)
		}
		p.end()
	}
}

// words adds text. A section that says of itself that it is text keeps its marks.
func (p *page) words(raw string) {
	const from, to = "<![CDATA[", "]]>"
	if inner, ok := strings.CutPrefix(raw, from); ok && strings.HasSuffix(inner, to) {
		p.put(NotePart, from)
		p.put(ValuePart, strings.TrimSuffix(inner, to))
		p.put(NotePart, to)
		return
	}
	p.put(ValuePart, raw)
}

// leaf is how many pieces belong to an element that holds only text on one line,
// up to its end.
func leaf(rest []xmlToken) int {
	for i, t := range rest {
		switch {
		case t.kind == '>':
			return i + 1
		case t.kind != 'x' || strings.Contains(t.raw, "\n"):
			return 0
		}
	}
	return 0
}

// tokens cuts a document into its pieces. It must have one element that holds all
// others, and every element must end.
func tokens(body string) (out []xmlToken, ok bool) {
	d := xml.NewDecoder(strings.NewReader(body))
	d.Entity = map[string]string{}
	// The text is UTF-8 by now, whatever it says about itself.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	from, depth, roots := 0, 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			return out, roots == 1 && depth == 0
		}
		to := int(d.InputOffset())
		if err != nil || to > len(body) || len(out) > 6*maxReaderLines {
			return nil, false
		}
		x := xmlToken{kind: '!', raw: body[from:to]}
		switch t.(type) {
		case xml.StartElement:
			x.kind = '<'
			if depth++; depth == 1 {
				roots++
			}
		case xml.EndElement:
			depth--
			if from == to { // of <a/>, which is one piece
				continue
			}
			x.kind = '>'
		case xml.CharData:
			x.kind = 'x'
			if depth == 0 && strings.TrimSpace(x.raw) != "" {
				return nil, false
			}
		}
		if depth > maxDepth {
			return nil, false
		}
		out, from = append(out, x), to
	}
}

// trimLines takes away the empty lines around a text, and the space after it. The
// space before its first word stays if the text has several lines, since they may
// be lined up.
func trimLines(s string) string {
	s = strings.TrimRight(s, " \t\r\n")
	if !strings.Contains(strings.TrimSpace(s), "\n") {
		return strings.TrimSpace(s)
	}
	for {
		line, rest, more := strings.Cut(s, "\n")
		if !more || strings.TrimSpace(line) != "" {
			return s
		}
		s = rest
	}
}

// tag adds the start or the end of an element. The space between attributes is
// layout, and what is in quotes is not.
func (p *page) tag(raw string) {
	i := 1
	if raw[1] == '/' {
		i = 2
	}
	p.add(SignPart, raw[:i])
	name := i + strings.IndexAny(raw[i:], " \t\r\n/>")
	p.add(NamePart, raw[i:name])
	for i = name; i < len(raw) && !p.bad; {
		switch c := raw[i]; c {
		case ' ', '\t', '\r', '\n':
			i++
		case '=', '/', '>':
			p.add(SignPart, raw[i:i+1])
			i++
		case '"', '\'':
			n := i + 1 + strings.IndexByte(raw[i+1:], c) + 1
			p.put(ValuePart, raw[i:n])
			i = n
		default:
			n := i + strings.IndexAny(raw[i:], " \t\r\n=/>")
			p.add(SignPart, " ")
			p.add(FieldPart, raw[i:n])
			i = n
		}
	}
}
