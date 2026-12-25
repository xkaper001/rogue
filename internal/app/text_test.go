package app

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzText(f *testing.F) {
	f.Add("a\x1b[2J\u202e\n", 3)
	f.Fuzz(func(t *testing.T, s string, at int) {
		if e := Escape(s); strings.ContainsFunc(e, hidden) {
			t.Errorf("Escape left something hidden in %q", e)
		}
		var b strings.Builder
		w := Screen{W: &b}
		if at >= 0 && at <= len(s) {
			w.Add(s[:at])
			w.Add(s[at:])
		}
		if strings.ContainsFunc(b.String(), func(r rune) bool { return r != '\n' && r != '\t' && hidden(r) }) || !utf8.ValidString(b.String()) {
			t.Errorf("Screen let %q through", b.String())
		}
	})
}
