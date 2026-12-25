package main

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// hidden reports characters that could change what a person sees.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// escape makes hidden characters visible, for text on one line.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' {
			b.WriteString("\\n")
		} else if hidden(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// screen removes control characters from the output of a tool, so that a target
// cannot take over the terminal.
type screen struct {
	w    io.Writer
	rest []byte // a character that has not fully arrived
}

func (s *screen) add(text string) {
	b := append(s.rest, text...)
	var out strings.Builder
	for len(b) > 0 && utf8.FullRune(b) {
		r, n := utf8.DecodeRune(b)
		if r == '\n' || r == '\t' || !hidden(r) {
			out.WriteRune(r)
		}
		b = b[n:]
	}
	s.rest = append([]byte(nil), b...)
	_, _ = io.WriteString(s.w, out.String())
}
