package export

import (
	"bytes"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/xkaper001/rogue/internal/redact"
)

// colours are what tools print to colour a word, which may split a password or
// the name in front of it.
var colours = regexp.MustCompile("\x1b\\[[0-9;:]*[mK]")

// NoColours takes the colours out of what a tool printed.
func NoColours(s string) string { return colours.ReplaceAllString(s, "") }

// Clean hides known credentials and whatever looks like a secret, and then runs
// more. A nil hider hides nothing.
func Clean(h *redact.Hider, more func(string) string) func(string) string {
	return func(s string) string {
		if h != nil {
			s, _ = h.Hide(NoColours(s))
			s = redact.Secrets(s)
		}
		if more != nil {
			s = more(s)
		}
		return s
	}
}

// MostChecked is the largest file that is searched for passwords.
const MostChecked = 4 << 20

// Evidence cleans what a tool printed or a file held. If it cannot be checked it
// says why, and then it must stay out.
func Evidence(b []byte, clean func(string) string) (out []byte, why string) {
	if len(b) > MostChecked {
		return nil, "it is too big to check for passwords and names"
	}
	if !isText(b) {
		return nil, "it is not text, so it cannot be checked for passwords and names"
	}
	lines := strings.Split(clean(strings.ReplaceAll(string(b), "\r\n", "\n")), "\n")
	for i, l := range lines {
		cells := strings.Split(l, "\t")
		for j, c := range cells {
			cells[j] = Visible(c)
		}
		lines[i] = strings.Join(cells, "\t")
	}
	return []byte(strings.Join(lines, "\n")), ""
}

// isText allows a few bytes that are not UTF-8, as old web servers send.
func isText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	bad := 0
	for rest := b; len(rest) > 0; {
		r, n := utf8.DecodeRune(rest)
		if r == utf8.RuneError && n == 1 {
			bad++
		}
		rest = rest[n:]
	}
	return bad*20 <= len(b)
}
