package export

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// hostile is what a target could send.
var hostile = []string{
	"\x1b[2J\x1b]0;owned\a", "<script>alert(1)</script>", `"><img src=x onerror=alert(1)>`, "[click](http://evil.test/)", "![x](http://evil.test/x.png)",
	"http://evil.test/ www.evil.test someone@evil.test", "\u202egnp.exe", "a|b\n| - | - |\n# big\n---\n> x", "```\n~~~", "1. one", "&lt;b&gt; &#60;", strings.Repeat("W", 5000),
	"中文 😀 عربي", "=1+1", "-- \n<!--", "\\", "$x^2$", "\xff\xfe", "a) Tj ET (b", "\u2028x\u200by",
}

func everywhere(s string) Doc {
	return Doc{{Kind: Title, Text: s}, {Kind: Heading, Text: s}, {Kind: Smaller, Text: s}, {Kind: Warning, Text: s}, {Kind: Text, Text: s},
		{Kind: List, Rows: [][]string{{s}, {s}}}, {Kind: Facts, Rows: [][]string{{"Name", s}}}, {Kind: Table, Head: []string{"A", s}, Rows: [][]string{{s, s}, {"b", s}}}}
}

func noControl(t *testing.T, what string, b []byte) {
	t.Helper()
	for _, r := range string(b) {
		if r != '\n' && Hidden(r) || r == '\ufffe' {
			t.Errorf("%s holds the hidden character %q", what, r)
			return
		}
	}
}

func TestHTMLIsOnlyText(t *testing.T) {
	tag := regexp.MustCompile(`<[^>]*>`)
	own := regexp.MustCompile(`^<(?:!doctype html|html lang="en"|meta [a-z-]+="[^"]*"(?: content="[^"]*")?|p class="warning"|/?(?:html|head|title|style|body|h1|h2|h3|p|br|ul|li|dl|dt|dd|table|thead|tbody|tr|th|td))>$`)
	for _, s := range hostile {
		b := HTML(everywhere(s))
		noControl(t, "the page", b)
		for _, x := range tag.FindAllString(string(b), -1) {
			if !own.MatchString(x) {
				t.Errorf("%q made the tag %s", s, x)
			}
		}
	}
	b := string(HTML(Doc{{Kind: Title, Text: "Hello"}}))
	for _, want := range []string{"default-src 'none'", "style-src 'sha256-", "form-action 'none'", "<title>Hello</title>"} {
		if !strings.Contains(strings.ReplaceAll(b, "&#39;", "'"), want) {
			t.Errorf("%s is missing in %s", want, b)
		}
	}
	if strings.Contains(b, "<script") || strings.Contains(b, "http") && !strings.Contains(b, "http-equiv") || strings.Contains(b, "url(") {
		t.Error(b)
	}
}

func TestMarkdownIsOnlyText(t *testing.T) {
	bare := regexp.MustCompile("(?:^|[^\\\\])(?:\\\\\\\\)*[\\[\\]<`*_|~$@]")
	for _, s := range hostile {
		b := Markdown(everywhere(s))
		noControl(t, "the text", b)
		if strings.Contains(string(b), "://") || regexp.MustCompile(`(?i)www\.`).Match(b) {
			t.Errorf("%q can become a link", s)
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			line = strings.TrimPrefix(line, "> **Warning:** ")
			line = strings.TrimPrefix(line, "- **Name:** ")
			line = strings.TrimPrefix(line, "- ")
			line = strings.TrimSpace(strings.TrimLeft(line, "#"))
			if strings.HasPrefix(line, "|") {
				if n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"); n != 3 {
					t.Errorf("%q makes a row with %d lines: %s", s, n, line)
				}
				line = strings.ReplaceAll(strings.ReplaceAll(line, `\|`, ""), "|", "")
				if strings.Trim(line, "-") == "" {
					continue
				}
			}
			if bare.MatchString(line) || regexp.MustCompile(`^(?:[-+=]|#|[0-9]+[.)])`).MatchString(strings.TrimSpace(line)) {
				t.Errorf("%q still means something: %.200s", s, line)
			}
		}
	}
	got := string(Markdown(Doc{{Kind: Text, Text: "1. one\n- two\n<b>"}}))
	if want := "1\\. one  \n\\- two  \n\\<b\\>\n"; got != want {
		t.Errorf("%q", got)
	}
}
