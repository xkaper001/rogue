// Package sift shortens long output for the AI. The full text stays in the case.
package sift

import (
	"fmt"
	"regexp"
	"strings"
)

var worth = regexp.MustCompile(`(?i)\b(?:error|warn(?:ing)?|fail(?:ed|ure)?|denied|refused|timed? ?out|unable|cannot|fatal|critical|vulnerab\w*|exploit\w*|CVE-\d|anonymous|open|allowed)\b|\[(?:critical|high|medium|\+|!)\]`)

const longestLine = 400

// Shorten returns at most about most bytes of text, and whether something was
// left out. It keeps the start, the end and every line that looks like an error
// or a result, and says what is missing and that id holds everything.
func Shorten(text string, most int, id string) (string, bool) {
	if len(text) <= most {
		return text, false
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	cut := false
	for i, l := range lines {
		l = strings.TrimSuffix(l, "\r")
		if j := strings.LastIndexByte(l, '\r'); j >= 0 { // a progress line that was drawn over
			l, cut = l[j+1:], true
		}
		if len(l) > longestLine {
			l, cut = strings.ToValidUTF8(l[:longestLine], "")+fmt.Sprintf(" [%d more characters]", len(l)-longestLine), true
		}
		lines[i] = l
	}
	keep := make([]bool, len(lines))
	left := most - 200 // for the notes
	take := func(i int) bool {
		if i < 0 || i >= len(lines) || keep[i] {
			return true
		}
		if cost := len(lines[i]) + 1; cost <= left {
			keep[i] = true
			left -= cost
			return true
		}
		return false
	}
	// The ends get a third of the room each before the rest is looked at.
	whole := left
	for i := 0; i < len(lines) && whole-left < whole/3 && take(i); i++ {
	}
	for i := len(lines) - 1; i >= 0 && whole-left < whole*2/3 && take(i); i-- {
	}
	seen := map[string]bool{}
	for i, l := range lines {
		if !keep[i] && worth.MatchString(l) && !seen[l] {
			seen[l] = true
			if !take(i) {
				break
			}
		}
	}
	var b strings.Builder
	missing, all := 0, 0
	note := func() {
		if missing > 0 {
			fmt.Fprintf(&b, "[%d lines left out]\n", missing)
			all += missing
			missing = 0
		}
	}
	for i, l := range lines {
		if keep[i] {
			note()
			b.WriteString(l + "\n")
		} else {
			missing++
		}
	}
	note()
	if all == 0 && !cut {
		return text, false
	}
	return b.String() + fmt.Sprintf("[shortened: %d of %d lines left out. The full text is %s]\n", all, len(lines), id), true
}
