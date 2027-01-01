package main

import (
	"strings"

	"github.com/xkaper001/rogue/internal/export"
)

func init() {
	tasks = append(tasks, task{name: "export", steady: true, inputs: func(m *maker) [][]string {
		var out [][]string
		for _, s := range m.more([]string{
			"<script>alert(1)</script>", `"><img src=x>`, "[click](http://evil.test/)", "![x](HTTP://evil.test/x.png) WWW.evil.test", "\x1b[2J\x1b]0;owned\a", "\u202egnp.exe",
			"a|b\n| - | - |\n# big\n---\n> x", "```\n~~~", "1. one\n12) two", "&lt;b&gt; &#60; 'a' \"b\"", "中文 😀 عربي", "=1+1", "-- \n<!--", "\\", "$x^2$", "a_www.b_c", "\u2028x\u200by\ufeff",
			"One\ntwo\n\n\n- a\n  more\n- b\nthree\n\nfour\n- c", "- \n-\n -x\n\t- y", "\U000e0001 tag\r\n,x\r", "＝1", "", " ", "\u00a0- a\u00a0", "someone@evil.test ~x~ *y* `z`",
		}, 6000, "\n", "- ", "\t", "|", "www.", "://", "\\", "\"", "'", "=", "<", "&", "\u202e", "1.", " ", "é", "😀", "\r\n", ",", "\n\n", "\x7f", "@") {
			out = append(out, []string{strings.ToValidUTF8(s, "\ufffd")}) // a case holds no other text
		}
		return out
	}, answers: func(in []string) []string {
		s := in[0]
		d := append(export.Doc{{Kind: export.Title, Text: s}, {Kind: export.Heading, Text: s}, {Kind: export.Smaller, Text: s}, {Kind: export.Warning, Text: s}, {Kind: export.Text, Text: s},
			{Kind: export.Facts, Rows: [][]string{{"Name", s}}}, {Kind: export.Table, Head: []string{"A", s}, Rows: [][]string{{s, s}, {"b", s}}}}, export.Prose(s)...)
		f := export.Findings{Made: "now", Log: s, List: []export.Finding{{ID: "F-001", Title: s, Severity: "low", Status: "open", Where: s, Summary: s, Fix: s, Evidence: []string{"E-001", s}}}, LeftOut: []string{"F-002"}}
		table, err1 := f.CSV()
		list, err2 := f.JSON()
		if err1 != nil || err2 != nil {
			return []string{"error"}
		}
		return []string{row(string(export.HTML(d)), string(export.Markdown(d)), string(table), string(list))}
	}})
}
