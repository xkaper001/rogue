package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/xkaper001/rogue/internal/app"
)

func init() {
	tasks = append(tasks, task{name: "laidout", steady: true, inputs: documents, answers: func(in []string) []string {
		out := []any{}
		for _, l := range app.LayOut(in[0]) {
			parts := ""
			for _, p := range l.Parts {
				parts += fmt.Sprintf("%d:%d ", p.End, p.Kind)
			}
			out = append(out, l.Indent, l.Text, parts)
		}
		return []string{row(out...)}
	}})
}

// What decides whether a text is a document, and where its parts end.
var documentBits = []string{
	"<", ">", "/", "\"", "'", "=", "{", "}", "[", "]", ",", ":", " ", "\n", "\r\n", "\t", "&", ";", "#", "!", "?", "-", "--", "]]>", "<![CDATA[", "<!--", "-->", "<?", "?>", "<?xml version=\"1.1\"?>",
	"<b>", "</b>", "<b/>", "<b c='d'>", "&lt;", "&#60;", "&#x3c;", "&#0;", "&#xD800;", "&#x110000;", "&nbsp;", "<!DOCTYPE a [<!ENTITY x \"y\">]>", "<!x '>' \"<\" <y>>",
	"1", "0", "-0", "01", "1.", ".5", "1e5", "1E+", "true", "null", "\\", "\\u00e9", "\\u12", "\\x", "\"a\":", "\x00", "\x1b", "\x7f", "\u200b", "\u202e", "\ufffe", "\uffff", "\ufffd", "é", "中", "a:b", "a:b:c", ":", "_", ".", "·", "\u0300", "\U0001f480",
}

func documents(m *maker) [][]string {
	seeds := []string{
		"<a:b xmlns:a='x'>\n  text\n    more\n\n</a:b>", "<?xml version='1.0' encoding='x' standalone=\"yes\"?>\n<é ü='1'>·</é>", "<a b = \"1\"c='2' />", "<a>x<!-- a - b --><?do it?>y</a >", "<a>\r\n<b>x\r\n y</b>\r\n</a>",
		"<!DOCTYPE a [<!-- ' --><!ELEMENT a \"<>\">]><a>]]</a>", "<a><![CDATA[a]]]]><![CDATA[>b]]></a>", `{"a":[1,-2.5e+3,{"b":"\\\"\u00e9/\/"}],"a":{},"":[ ]}`, "{}\n[1]\r\n\n[\"\u202e\"]", " [true,false,null,\"\t\"]", `["a" , "b" ]`,
	}
	for _, s := range fromTests("app") {
		if t := strings.TrimSpace(s); len(s) < 4000 && t != "" && strings.ContainsAny(t[:1], "<[{") {
			seeds = append(seeds, s)
		}
	}
	n := 40000
	if os.Getenv("MORE") != "" {
		n = 1000000
	}
	in := m.more(seeds, n, documentBits...)
	// Every letter that could begin a name, or stand in one.
	for r := rune(0); r < 0x11000; r += 1 + rune(m.rnd.IntN(8)) {
		in = append(in, "<"+string(r)+"/>", "<a"+string(r)+"/>")
	}
	for n := 62; n < 68; n++ {
		in = append(in, strings.Repeat("[", n)+strings.Repeat("]", n), strings.Repeat("<a>", n)+"x"+strings.Repeat("</a>", n), strings.Repeat("<a>", n)+"<b/>"+strings.Repeat("</a>", n))
	}
	return each(allValid(in))
}
