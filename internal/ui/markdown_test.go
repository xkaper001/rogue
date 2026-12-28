package ui

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

// onlyStyle fails if anything but colours and visible text is left.
func onlyStyle(t *testing.T, name string, rows []string, w int) string {
	t.Helper()
	text := unstyled(strings.Join(rows, "\n"))
	for i, row := range strings.Split(text, "\n") {
		if n := cellWidth(row); n > w {
			t.Errorf("%s: line %d is %d cells wide, not %d: %q", name, i+1, n, w, row)
		}
		if app.Escape(row) != row {
			t.Errorf("%s: line %d holds a hidden character: %q", name, i+1, row)
		}
	}
	return text
}

// What a target sent may be in the text of a report.
var hostile = map[string]string{
	"escapes":        "a \x1b[2J\x1b[H\x1b]0;owned\a\x1b]52;c;eA==\x1b\\ \x1bP1$qm\x1b\\ \x1b_G;AAAA\x1b\\ b",
	"C1":             "a \u009b2J \u009d0;owned\u009c \u0090q\u009c b",
	"colours":        "\x1b[31mred\x1b[0m \x1b[8mhidden\x1b[28m",
	"entities":       "&#27;[2J &#x1b;]0;owned&#7; &#x9b;2J &#155; &Tab; &NewLine; &#8238;abc &#x202e; &ZeroWidthSpace; &#0;",
	"in a code span": "`&#27;[2J \x1b[2J`",
	"in a block":     "```sh\n\x1b[2J&#27;[2J\n\u202eabc\n```\n\n    \x1b]0;x\a",
	"in a language":  "```\x1b]0;x\a&#27;[2J\nx\n```",
	"in a table":     "| a&#27;[2J | \x1b[2J |\n|---|---|\n| &#8238;x | [l](http://evil.test/&#27;[2J) |",
	"in a heading":   "# &#27;[2J\n\n&#27;]0;x&#7;\n===",
	"links":          "[a](http://evil.test) <http://evil.test/b> http://evil.test/c [d](http://evil.test/&#7;&#27;[2J) [e](javascript:x) mail@evil.test www.evil.test",
	"link by name":   "[a][b] [b]\n\n[b]: http://evil.test/%1b%07 \"title\x1b[2J\"",
	"images":         "![i](http://evil.test/i.png) ![j](/etc/passwd) ![k](file:///etc/hosts) ![l](data:image/png;base64,iVBORw0KGgo=) [![m](http://evil.test/m.svg)](http://evil.test)",
	"html":           "<b>x</b> <img src=http://evil.test/i.png> <a href='http://evil.test'>y</a>\n\n<script>\nalert(1)\n</script>\n\n<!-- hidden -->",
	"direction":      "\u202egnp.exe\u2066 a\u200bb \u2028 \u2029 \ufeff \u00ad",
	"bad UTF-8":      "a\xff\xfe\x9b2Jb \xc2",
	"task":           "- [x] \x1b[2J\n- [ ] &#27;[2J",
	"footnote":       "a[^1]\n\n[^1]: &#27;[2J",
	"reserved":       "\ue000 \ue001 \ue002 \U0010fffd",
	"wide":           strings.Repeat("中", 300) + " " + strings.Repeat("W", 400) + "\n\n```\n" + strings.Repeat("x", 300) + "\n```\n\n| " + strings.Repeat("y", 300) + " | b |\n|---|---|\n| c | " + strings.Repeat("👩‍💻", 90) + " |",
	"nothing":        " \n\t\n",
}

func TestHostileMarkdownOnlyEmitsStyle(t *testing.T) {
	for name, text := range hostile {
		for _, w := range []int{8, 21, 56, 110} {
			got := onlyStyle(t, name, markdown(rose, text, w), w)
			if strings.Contains(got, "\x1b") {
				t.Errorf("%s: %q", name, got)
			}
		}
	}
}

// The filter alone is enough, whatever glamour may do one day.
func TestOnlyStylesPassTheFilter(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b[1;38;2;1;2;3mx\x1b[m":                                     "\x1b[1;38;2;1;2;3mx\x1b[m",
		"\x1b[4:3mx\x1b[0m":                                             "\x1b[4:3mx\x1b[0m",
		"\x1b]8;id=1;http://evil.test\x1b\\link\x1b]8;;\x1b\\":          "link",
		"\x1b]8;;http://evil.test\alink\x1b]8;;\a":                      "link",
		"a\x1b[2Jb\x1b[10;10Hc\x1b[?1049hd":                             "abcd",
		"a\x1bPq#0\x1b\\b\x1b_Gf=1;AA\x1b\\c\x1b^x\x1b\\d\x1bXy\x1b\\e": "abcde",
		"a\x1b]0;never ends":                                            `a\u001b]0;never ends`,
		"a\x1bcb\x1b(0c\x1b":                                            `a\u001bcb\u001b(0c\u001b`,
		"a\u009b2Jb\rc\bd":                                              `a\u009b2Jb\u000dc\u0008d`,
		"\u202eabc\nd":                                                  "\\u202eabc\nd",
		"\x1b[31;\x1b[2Jx":                                              `\u001b[31;x`,
		"\x1b[>4;2mx\x1b[=1mx\x1b[1 mx\x1b[1$mx":                        "xxxx",
	} {
		if got := onlyColours(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

// Rogue shows text as the exports print it, and nothing that somebody wrote
// is missing.
func TestMarkdownHidesNothing(t *testing.T) {
	for in, want := range map[string]string{
		"a <b>x</b> &lt; &#27; &amp; y":  "a <b>x</b> &lt; &#27; &amp; y",
		"<!-- secret -->":                "<!-- secret -->",
		"<script>\nalert(1)\n</script>":  "<script> alert(1) </script>",
		"[a](http://b.test/?c=1&d=2)":    "a http://b.test/?c=1&d=2",
		"[a](http://b.test \"a title\")": "[a](http://b.test \"a title\")",
		"[a](#somewhere)":                "[a](#somewhere)",
		"a\n\n[b]: http://c.test":        "a [b]: http://c.test",
		"![pic](http://b.test/i.png)":    "pic http://b.test/i.png",
		"a \x1b[2J\u202eb":               `a \u001b[2J\u202eb`,
		"\ue000<":                        `\ue000<`,
		"one\ntwo":                       "one two",
		"`<b>&amp;`":                     "<b>&amp;",
	} {
		got := strings.Join(strings.Fields(onlyStyle(t, in, markdown(rose, in, 100), 100)), " ")
		if !strings.Contains(got, want) {
			t.Errorf("%q:\n%s", in, got)
		}
	}
}

func TestMarkdownIsDrawn(t *testing.T) {
	text := "# Big\n\nSome **bold** and *slanted* text with `code`.\nThe next line.\n\n1. one\n2. two\n   - inner\n\n> quoted\n\n| a | b |\n|---|---|\n| c | d |\n\n```\n  kept   as it is\n```\n- [x] done"
	got := onlyStyle(t, "all", markdown(rose, text, 60), 60)
	for _, want := range []string{"Big\n", "Some bold and slanted text with code.", "\nThe next line.", "1. one", "2. two", "• inner", "│ quoted", "a", "  kept   as it is", "[✓] done"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	for _, no := range []string{"**", "*slanted", "`", "# ", "```", "|---"} {
		if strings.Contains(got, no) {
			t.Errorf("%q is left:\n%s", no, got)
		}
	}
	if strings.HasPrefix(got, "\n") || strings.HasSuffix(got, "\n") {
		t.Errorf("empty lines around it: %q", got)
	}
}

// The colours are Rogue's, and change with the theme.
func TestMarkdownFollowsTheTheme(t *testing.T) {
	blue := newLook(Themes[2])
	a, b := strings.Join(markdown(rose, "a `code` b", 40), "\n"), strings.Join(markdown(blue, "a `code` b", 40), "\n")
	if a == b || unstyled(a) != unstyled(b) {
		t.Errorf("%q\n%q", a, b)
	}
}

// Text that is made to be slow is drawn in time all the same.
func TestMarkdownIsNeverSlow(t *testing.T) {
	const most = 16 << 10 // a section may be four times as long
	for name, part := range map[string]string{"brackets": "[", "images": "![", "stars": "*a ", "underscores": "_a", "quotes": ">", "quoted": "> ", "items": "- ", "ticks": "`a", "tables": "|a", "backslashes": "\\", "links": "[a](", "tildes": "~a ", "entities": "&#27;", "lines": "a\n", "headings": "# a\n\n", "rows": "| a | b |\n|---|---|\n", "words": "word ", "one word": "W", "addresses": "http://a.test ", "numbers": "1. ", "tags": "<a ", "a list in a list": "- a\n  ", "quote in a list": "* > ", "footnotes": "[^a]:a\n", "open orders": "\x1b]", "hard breaks": "a  \n", "definitions": "a\n: b\n\n", "tasks": "- [ ] a\n"} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			onlyStyle(t, name, markdown(rose, strings.Repeat(part, most/len(part)), 80), 80)
			took := time.Since(start)
			t.Logf("%-12s %v", name, took)
			if took > 10*time.Second {
				t.Errorf("it took %v", took)
			}
		})
	}
	deep := ""
	for i := range 300 {
		deep += strings.Repeat("  ", i) + "- a\n"
	}
	start := time.Now()
	onlyStyle(t, "deep", markdown(rose, deep, 80), 80)
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a deep list took %v", took)
	}
}

func TestLongTextIsCutWhereNothingBreaks(t *testing.T) {
	text := strings.Repeat("word ", 10) + "\n\n```\n" + strings.Repeat("code\n\n", 20) + "```\n\n1. one\n\n   more of one\n\nlast"
	got := parts(text, 20)
	if strings.Join(got, "\n") != text || len(got) != 4 || !strings.HasPrefix(got[1], "```") || !strings.Contains(got[2], "more of one") {
		t.Errorf("%d parts: %q", len(got), got)
	}
	if got := parts("short\n\ntext", 20); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

// Whatever comes in, only visible text and colours come out, and nothing stops.
func TestRandomMarkdown(t *testing.T) {
	bits := []string{"a", " ", "\n", "\n\n", "word", "*", "**", "_", "`", "```\n", "~~~\n", "#", "# ", ">", "- ", "1. ", "  ", "    ", "\t", "|", "|---|\n", "[", "]", "(", ")", "!", ":", "[^1]", "<", ">", "<b>", "&#27;", "&", ";", "\\", "\x1b", "\x1b[2J", "\x1b]8;;x\a", "\u009b", "\u202e", "中", "👩‍💻", "http://a.test/", "~~", "- [x] ", "---\n", "===\n", "\xff", "\ue000", "\r"}
	r := rand.New(rand.NewPCG(1, 2))
	for range 1500 {
		text := ""
		for range r.IntN(40) {
			text += bits[r.IntN(len(bits))]
		}
		w := 8 + r.IntN(80)
		if onlyStyle(t, text, markdown(rose, text, w), w); t.Failed() {
			t.Fatalf("%q", text)
		}
	}
}
