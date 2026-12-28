package ui

import (
	"regexp"
	"strings"

	"charm.land/glamour/v2"
	"charm.land/glamour/v2/ansi"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// Markdown gives these a meaning that would hide what somebody wrote, or turn it
// into something else: tags, entities, and links whose address is not shown.
// They are replaced by characters without a meaning, and put back at the end.
const (
	asLess, asAnd, asBracket = "\ue000", "\ue001", "\ue002"
)

var (
	setAside = strings.NewReplacer("<", asLess, "&", asAnd, asLess, `\ue000`, asAnd, `\ue001`, asBracket, `\ue002`, "\t", "    ")
	putBack  = strings.NewReplacer(asLess, "<", asAnd, "&", asBracket, "]")
	// The address of a named link, one inside the page, and one with a title.
	unseen = regexp.MustCompile(`\](:|\(#|\([^)\n]*[ \n])`)
	// Nobody writes a list in a list this deep, and each level takes longer.
	tooDeep = regexp.MustCompile(`(?m)^(?: *(?:(?:>|[-+*] |[0-9]{1,9}[.)] ) *){9}| {40,}(?:>|[-+*] |[0-9]{1,9}[.)] ))`)
)

// markdown draws text that somebody wrote, w cells wide. The text may hold
// anything a target sent, so hidden characters are made visible first, and only
// colours pass afterwards. It loads nothing. It can take a while, so call it
// away from the screen.
func markdown(l look, text string, w int) (rows []string) {
	defer func() {
		if recover() != nil { // no text may stop Rogue
			rows = unread(l, text, w)
		}
	}()
	lines := strings.Split(strings.ToValidUTF8(strings.ReplaceAll(text, "\r\n", "\n"), "\ufffd"), "\n")
	for i := range lines {
		lines[i] = app.Escape(setAside.Replace(lines[i]))
	}
	if tooDeep.MatchString(text) {
		return unread(l, text, w)
	}
	in := unseen.ReplaceAllString(strings.Join(lines, "\n"), asBracket+"$1")
	r, err := glamour.NewTermRenderer(glamour.WithStyles(markdownStyle(l)), glamour.WithWordWrap(w), glamour.WithPreservedNewLines(), glamour.WithInlineTableLinks(true), glamour.WithImageProtocol(ansi.ImageProtocolNone))
	if err != nil {
		return unread(l, text, w)
	}
	for _, part := range parts(in, 8<<10) {
		out, err := r.Render(part)
		if err != nil {
			return unread(l, text, w)
		}
		if len(rows) > 0 {
			rows = append(rows, "")
		}
		rows = append(rows, fit(putBack.Replace(onlyColours(out)), w)...)
	}
	return rows
}

// unread is the text without any Markdown.
func unread(l look, text string, w int) []string {
	return fit(strings.Join(wrap(text, w, l.plain), "\n"), w)
}

// parts cuts long text at empty lines, because some of what glamour does takes
// four times as long for twice the text. It never cuts inside a block of code,
// or before a line that belongs to what is above it.
func parts(text string, most int) (out []string) {
	lines, size, from, fence := strings.Split(text, "\n"), 0, 0, ""
	for i, line := range lines {
		start, inside := strings.TrimLeft(line, " "), fence != ""
		switch {
		case fence != "" && strings.HasPrefix(start, fence):
			fence = ""
		case fence == "" && (strings.HasPrefix(start, "```") || strings.HasPrefix(start, "~~~")):
			fence = start[:3]
		}
		if size > most && !inside && i > 0 && lines[i-1] == "" && start == line && line != "" {
			out = append(out, strings.Join(lines[from:i], "\n"))
			size, from = 0, i
		}
		size += len(line) + 1
	}
	return append(out, strings.Join(lines[from:], "\n"))
}

// fit breaks what is still too long, and leaves out empty lines at both ends.
func fit(text string, w int) (out []string) {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRight(line, " ")
		if strings.TrimSpace(unstyled(line)) == "" {
			line = ""
		}
		if cellWidth(line) <= w {
			out = append(out, line)
			continue
		}
		for part := range strings.SplitSeq(lipgloss.Wrap(line, w, ""), "\n") {
			if cellWidth(part) > w { // it goes on past many dashes
				out = append(out, chop(unstyled(part), w)...)
			} else {
				out = append(out, part)
			}
		}
	}
	for len(out) > 0 && out[0] == "" {
		out = out[1:]
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// chop cuts plain text every w cells.
func chop(s string, w int) (out []string) {
	from, n := 0, 0
	for i, r := range s {
		c := cellWidth(string(r))
		if n+c > w && i > from {
			out, from, n = append(out, s[from:i]), i, 0
		}
		n += c
	}
	return append(out, s[from:])
}

// onlyColours takes out every order to the terminal except colours and styles,
// and makes all other hidden characters visible.
func onlyColours(s string) string {
	var b strings.Builder
	visible := func(s string) {
		for i, line := range strings.Split(s, "\n") {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(app.Escape(line))
		}
	}
	from := 0
	for at := 0; at < len(s); at++ {
		if s[at] != '\x1b' {
			continue
		}
		n, style := order(s[at:])
		if n == 0 {
			continue // not whole, so it becomes visible
		}
		if visible(s[from:at]); style {
			b.WriteString(s[at : at+n])
		}
		from = at + n
		at = from - 1
	}
	visible(s[from:])
	return b.String()
}

// order measures an order to the terminal at the start of s: one that starts
// with a bracket, or a text that has an end. It is 0 long if there is none.
func order(s string) (n int, style bool) {
	if len(s) < 2 {
		return 0, false
	}
	switch s[1] {
	case '[':
		rest := strings.TrimLeft(s[2:], "0123456789;:")
		style = strings.HasPrefix(rest, "m")
		rest = strings.TrimLeft(rest, "0123456789:;<=>?")
		rest = strings.TrimLeft(rest, " !\"#$%&'()*+,-./")
		if rest == "" || rest[0] < '@' || rest[0] > '~' {
			return 0, false
		}
		return len(s) - len(rest) + 1, style
	case ']', 'P', 'X', '^', '_':
		end := strings.IndexAny(s[2:], "\a\x1b")
		switch {
		case end < 0:
			return 0, false
		case s[2+end] == '\a':
			return end + 3, false
		case strings.HasPrefix(s[2+end:], "\x1b\\"):
			return end + 4, false
		}
	}
	return 0, false
}

// markdownStyle draws Markdown in the colours of the theme.
func markdownStyle(l look) ansi.StyleConfig {
	yes, two := true, uint(2)
	colour := func(c string) ansi.StylePrimitive { return ansi.StylePrimitive{Color: &c} }
	block := func(p ansi.StylePrimitive) ansi.StyleBlock { return ansi.StyleBlock{StylePrimitive: p} }
	heading, bar, one := colour(text), "│ ", uint(1)
	heading.Bold, heading.BlockSuffix = &yes, "\n"
	first := colour(l.Bright)
	first.Bold = &yes
	link := colour(l.Soft)
	link.Underline = &yes
	rule := colour(lines)
	rule.Format = "\n────────\n"
	quote := block(colour(secondary))
	quote.Indent, quote.IndentToken = &one, &bar
	code := block(colour(secondary))
	code.Margin = &two
	return ansi.StyleConfig{
		Text: colour(text), BlockQuote: quote, List: ansi.StyleList{LevelIndent: 2},
		Heading: block(heading), H1: block(first),
		Strikethrough: ansi.StylePrimitive{CrossedOut: &yes}, Emph: ansi.StylePrimitive{Italic: &yes}, Strong: ansi.StylePrimitive{Bold: &yes},
		HorizontalRule: rule, Item: ansi.StylePrimitive{BlockPrefix: "• "}, Enumeration: ansi.StylePrimitive{BlockPrefix: ". "},
		Task: ansi.StyleTask{Ticked: "[✓] ", Unticked: "[ ] "},
		Link: link, Image: link, Code: block(colour(l.Soft)), CodeBlock: ansi.StyleCodeBlock{StyleBlock: code},
	}
}
