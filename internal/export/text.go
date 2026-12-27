package export

import (
	"fmt"
	"strings"
	"unicode"
)

// Hidden reports characters that nobody sees, but that change what is shown:
// control characters, and those that turn the direction of the text around.
func Hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// Visible writes hidden characters as \u001b. Line ends stay, and a tab becomes a
// space.
func Visible(s string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(strings.ReplaceAll(s, "\r\n", "\n"), "\ufffd") {
		switch {
		case r == '\n':
			b.WriteRune(r)
		case r == '\t':
			b.WriteByte(' ')
		case Hidden(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// oneLine is Visible for a place that has room for one line.
func oneLine(s string) string { return strings.Join(strings.Fields(Visible(s)), " ") }
