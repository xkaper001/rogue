package ui

import (
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
)

func cellWidth(s string) int { return lipgloss.Width(s) }

// cut shortens text to at most n cells, ending in tail if anything was lost.
func cut(s string, n int, tail string) string {
	if cellWidth(s) <= n {
		return s
	}
	if n -= cellWidth(tail); n <= 0 {
		return ""
	}
	return lipgloss.NewStyle().MaxWidth(n).Render(s) + tail
}

// cutFront shortens plain text to n cells and keeps its end, which is what tells
// two long paths apart.
func cutFront(s string, n int) string {
	if cellWidth(s) <= n {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && cellWidth(string(r))+1 > n {
		r = r[1:]
	}
	return "…" + string(r)
}

var styling = regexp.MustCompile("\x1b\\[[0-9;:]*m")

// unstyled removes the colours Rogue itself added. It is not for text from a
// target: see app.Escape.
func unstyled(s string) string { return styling.ReplaceAllString(s, "") }

func spaces(n int) string { return strings.Repeat(" ", max(0, n)) }
