package export

import (
	"regexp"
	"strings"
)

// special are the characters that mean something in Markdown wherever they are.
var special = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`, `<`, `\<`, `>`, `\>`, `&`, `\&`, `|`, `\|`, `~`, `\~`, `$`, `\$`, `@`, `\@`,
	`://`, `:\/\/`, // a web address must not become a link
)

var (
	// begins are the characters that mean something at the start of a line.
	begins = regexp.MustCompile(`^(?:[#+=-]|[0-9]+[.)])`)
	www    = regexp.MustCompile(`(?i)\bwww\.`)
)

// escape makes text mean only itself in Markdown. What it gets is one line.
func escape(s string) string {
	s = www.ReplaceAllStringFunc(special.Replace(oneLine(s)), func(w string) string { return w[:3] + `\.` })
	if at := begins.FindString(s); at != "" {
		s = s[:len(at)-1] + `\` + s[len(at)-1:]
	}
	return s
}

// Markdown writes a report as Markdown. Text from the case cannot become a link,
// an image, HTML or anything else.
func Markdown(d Doc) []byte {
	var b strings.Builder
	for i, x := range d {
		if i > 0 {
			b.WriteString("\n")
		}
		switch x.Kind {
		case Title:
			b.WriteString("# " + escape(x.Text) + "\n")
		case Heading:
			b.WriteString("## " + escape(x.Text) + "\n")
		case Smaller:
			b.WriteString("### " + escape(x.Text) + "\n")
		case Warning:
			b.WriteString("> **Warning:** " + escape(x.Text) + "\n")
		case Text:
			lines := strings.Split(x.Text, "\n")
			for i, l := range lines {
				b.WriteString(escape(l))
				if i < len(lines)-1 {
					b.WriteString("  ") // a line end that counts
				}
				b.WriteString("\n")
			}
		case List:
			for _, r := range x.Rows {
				b.WriteString("- " + escape(r[0]) + "\n")
			}
		case Facts:
			for _, r := range x.Rows {
				b.WriteString("- **" + escape(r[0]) + ":** " + escape(r[1]) + "\n")
			}
		case Table:
			row := func(cells []string) {
				for _, c := range cells {
					b.WriteString("| " + escape(c) + " ")
				}
				b.WriteString("|\n")
			}
			row(x.Head)
			b.WriteString(strings.Repeat("|---", len(x.Head)) + "|\n")
			for _, r := range x.Rows {
				row(r)
			}
		}
	}
	return []byte(b.String())
}
