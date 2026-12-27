package export

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"strings"
)

const style = `body{font:16px/1.5 system-ui,sans-serif;color:#18181b;background:#fff;max-width:56rem;margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}
h1{font-size:1.8rem;line-height:1.2}h2{margin-top:2.5rem;border-bottom:1px solid #d4d4d8}h3{margin-top:1.8rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.35rem .6rem;border-bottom:1px solid #e4e4e7}th{color:#52525b}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.2rem 1rem}dt{color:#52525b}dd{margin:0}
.warning{border:2px solid #b91c1c;color:#b91c1c;padding:.6rem 1rem;font-weight:bold}
@media print{body{margin:0;max-width:none}}`

// policy lets the page load nothing and run nothing. Only the style above
// counts.
func policy() string {
	sum := sha256.Sum256([]byte(style))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'"
}

// HTML writes a report as one page. It has no scripts and no links, and loads
// nothing from anywhere.
func HTML(d Doc) []byte {
	var b strings.Builder
	text := func(s string) string { return html.EscapeString(Visible(s)) }
	in := func(tag, s string) { b.WriteString("<" + tag + ">" + s + "</" + tag + ">") }
	title := "Report"
	for _, x := range d {
		if x.Kind == Title {
			title = oneLine(x.Text)
			break
		}
	}
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"" + html.EscapeString(policy()) +
		"\">\n<meta name=\"viewport\" content=\"width=device-width\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<title>" + html.EscapeString(title) + "</title>\n<style>" + style + "</style>\n</head>\n<body>\n")
	for _, x := range d {
		switch x.Kind {
		case Title:
			in("h1", text(x.Text))
		case Heading:
			in("h2", text(x.Text))
		case Smaller:
			in("h3", text(x.Text))
		case Warning:
			b.WriteString("<p class=\"warning\">" + text(x.Text) + "</p>")
		case Text:
			in("p", strings.ReplaceAll(text(x.Text), "\n", "<br>\n"))
		case List:
			b.WriteString("<ul>\n")
			for _, r := range x.Rows {
				in("li", text(r[0]))
				b.WriteString("\n")
			}
			b.WriteString("</ul>")
		case Facts:
			b.WriteString("<dl>\n")
			for _, r := range x.Rows {
				in("dt", text(r[0]))
				in("dd", text(r[1]))
				b.WriteString("\n")
			}
			b.WriteString("</dl>")
		case Table:
			row := func(tag string, cells []string) {
				b.WriteString("<tr>")
				for _, c := range cells {
					in(tag, text(c))
				}
				b.WriteString("</tr>\n")
			}
			b.WriteString("<table>\n<thead>\n")
			row("th", x.Head)
			b.WriteString("</thead>\n<tbody>\n")
			for _, r := range x.Rows {
				row("td", r)
			}
			b.WriteString("</tbody>\n</table>")
		}
		b.WriteString("\n")
	}
	b.WriteString("</body>\n</html>\n")
	return []byte(b.String())
}
