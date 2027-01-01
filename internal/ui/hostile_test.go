package ui

import (
	"regexp"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// style is all that Rogue itself may send to change how text looks.
var style = regexp.MustCompile("\x1b\\[[0-9;:]*m")

// safe checks that nothing on the screen can move the cursor, change the title
// of the window or turn text around, at every size, and that every line fits.
func (d *driver) safe(name string) {
	d.t.Helper()
	for _, s := range sizes {
		d.size(s.w, s.h)
		lines := strings.Split(d.m.draw(), "\n")
		if len(lines) != s.h {
			d.t.Errorf("%s %s: %d lines", name, s.name, len(lines))
		}
		for i, line := range lines {
			if n := cellWidth(line); n != s.w {
				d.t.Errorf("%s %s: line %d is %d cells wide", name, s.name, i+1, n)
			}
			if text := style.ReplaceAllString(line, ""); strings.ContainsFunc(text, func(r rune) bool { return app.Escape(string(r)) != string(r) }) {
				d.t.Errorf("%s %s: line %d holds a hidden character: %q", name, s.name, i+1, text)
			}
		}
	}
	d.size(160, 45)
}

func TestHostileTextOnEveryNewScreen(t *testing.T) {
	const bad = "\u202egnp.exe\u2066 &lt;b&gt;x&lt;/b&gt; [a](http://evil.test) =1+1 \U0001F480 中文 "
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "80 http Apa"+bad+strings.Repeat("W", 400), "8080 http "+strings.Repeat("中", 200)))
		d.press("y", "esc")
		d.importFile(apptest.NmapXML("10.0.0.5", "80 http Other"+bad, "9000 "+strings.Repeat("s", 300)+" y"))
		d.press("y", "esc")
		s, err := d.m.work.ws.Load(d.t.Context())
		if err != nil || len(s.Evidence) != 2 {
			d.t.Fatal(len(s.Evidence), err)
		}
		// As the agent could write it down from what a target said.
		for i, title := range []string{"=1+1 \x1b[2J\x1b]0;owned\a" + bad, strings.Repeat("long ", 300), "../../etc/passwd\r\n# x"} {
			f := app.FindingDraft{Title: title, Summary: title + "\n\x1b]52;c;eA==\a" + bad, Fix: bad, Severity: "low", Host: "10.0.0.5", Port: 80, Protocol: "tcp", Evidence: []int64{1}}
			if _, err := d.m.work.ws.SaveFinding(d.t.Context(), f); err != nil {
				d.t.Fatal(err)
			}
			if i < 2 {
				if err := d.m.work.ws.MoveFinding(d.t.Context(), int64(i+1), 1, 0); err != nil {
					d.t.Fatal(err)
				}
			}
		}
		d.run(d.m.work.reload(d.m))
		d.settle()
		for _, x := range []struct {
			name string
			keys []string
		}{
			{"Timeline", []string{"enter", "down", "down", "down", "down", "end"}},
			{"Checklist", []string{"enter", "down", "tab", "down"}},
			{"Graph", []string{"enter", "down", "down", "end", "tab", "down"}},
			{"Report", []string{"enter", "down", "down", "pgdown", "p", "pgdown", "end", "p", "tab", "down"}},
		} {
			d.choose(x.name)
			seen := false
			for _, k := range x.keys {
				d.press(k)
				d.safe(x.name + " after " + k)
				seen = seen || strings.Contains(d.text(), `\u202e`) || strings.Contains(d.text(), `\u001b`)
			}
			if !seen && x.name != "Checklist" { // which shows only what Rogue wrote
				d.t.Errorf("%s never showed what the target sent", x.name)
			}
			for range 4 {
				d.press("esc")
			}
		}
	})
}

// A target may try to draw what only Rogue draws: a stamp that waits for the
// operator, a tab, a field or a card. Its colours and lines never reach the screen.
func TestTargetsCannotDrawLikeRogue(t *testing.T) {
	stamp := newLook(Themes[0])
	marks := []string{paint(13, nil, stamp.waits("RUN THIS?")), paint(6, nil, stamp.stamp("AUTO")), strings.Join(stamp.framed("yes", true), "\n")}
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "80 http nginx"))
		d.press("y", "esc", "esc")
		for i, mark := range marks {
			f := app.FindingDraft{Title: mark + " x", Summary: "AUTO\r\n━━━━\n" + mark + "\n▸ enter run", Severity: "low", Host: "10.0.0.5", Port: 80, Protocol: "tcp", Evidence: []int64{1}}
			if _, err := d.m.work.ws.SaveFinding(d.t.Context(), f); err != nil {
				t.Fatal(i, err)
			}
		}
		d.run(d.m.work.reload(d.m))
		d.settle()
		yellow := ink(false, attention)
		field := ink(false, fieldBack)
		look := func(name string) {
			t.Helper()
			d.safe(name)
			for _, s := range sizes {
				d.size(s.w, s.h)
				for line := range strings.SplitSeq(d.m.draw(), "\n") {
					colours := strings.Join(style.FindAllString(line, -1), "") // without what is only text
					if strings.Contains(colours, yellow) || strings.Contains(colours, field) {
						t.Errorf("%s %s: a target drew %q", name, s.name, line)
					}
					// A stamp on a chosen name is Rogue's own. It shows all that the name holds.
					for _, part := range strings.Split(line, "\x1b[")[1:] {
						codes, words, _ := strings.Cut(part, "m")
						if strings.Contains(codes, ink(false, Themes[0].Primary)) && strings.TrimSpace(words) == "AUTO" {
							t.Errorf("%s %s: a target drew a stamp: %q", name, s.name, line)
						}
					}
				}
			}
			d.size(160, 45)
		}
		d.choose("Findings")
		look("Findings")
		d.press("enter")
		d.sees(`\u001b`)
		for range marks {
			look("Finding")
			d.press("down")
		}
		for range 4 {
			d.press("esc")
		}
		d.choose("Graph")
		d.press("enter", "end")
		look("Graph")
	})
}
