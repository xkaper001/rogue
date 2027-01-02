package ui

import (
	"bytes"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// contrast is the ratio of WCAG 2 between two colours such as #e11d48.
func contrast(a, b string) float64 {
	light := func(c string) float64 {
		n, _ := strconv.ParseUint(c[1:], 16, 32)
		part := func(shift int) float64 {
			v := float64(n>>shift&255) / 255
			if v <= 0.04045 {
				return v / 12.92
			}
			return math.Pow((v+0.055)/1.055, 2.4)
		}
		return 0.2126*part(16) + 0.7152*part(8) + 0.0722*part(0)
	}
	x, y := light(a), light(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}

// ink is how lipgloss writes a colour, in front of the text or behind it.
func ink(front bool, c string) string {
	n, _ := strconv.ParseUint(c[1:], 16, 32)
	kind := "48"
	if front {
		kind = "38"
	}
	return kind + ";2;" + strconv.Itoa(int(n>>16)) + ";" + strconv.Itoa(int(n>>8&255)) + ";" + strconv.Itoa(int(n&255))
}

// has checks that the text stands on the screen in this front and, if it is not
// empty, on this background.
func has(t *testing.T, drawn, text, front, back string) {
	t.Helper()
	for _, part := range strings.Split(drawn, "\x1b[")[1:] {
		codes, words, _ := strings.Cut(part, "m")
		if strings.Contains(words, text) && strings.Contains(codes, ink(true, front)) && (back == "" && !strings.Contains(codes, "48;") || back != "" && strings.Contains(codes, ink(false, back))) {
			return
		}
	}
	t.Errorf("%q is not there in %s on %q:\n%q", text, front, back, drawn)
}

func TestStampsAreReadableInEveryTheme(t *testing.T) {
	if len(Themes) != 8 {
		t.Errorf("%d themes", len(Themes))
	}
	for _, theme := range Themes {
		l, back := newLook(theme), theme.Deep
		if theme.Name == "Rose" {
			back = theme.Primary
		}
		if n := contrast("#ffffff", back); n < 4.5 {
			t.Errorf("%s: white on a stamp has a contrast of %.1f", theme.Name, n)
		}
		has(t, paint(8, nil, l.stamp("PLAN")), " PLAN ", "#ffffff", back)
		has(t, paint(14, nil, l.waits("RUN THIS?")), " RUN THIS? ", "#0b0b0e", "#fbbf24")
		if !l.stamped.GetBold() || !l.waiting.GetBold() {
			t.Errorf("%s: a stamp is not bold", theme.Name)
		}
		for _, on := range []string{background, raised, fieldBack} {
			if n := contrast(secondary, on); n < 4.5 {
				t.Errorf("grey on %s has a contrast of %.1f", on, n)
			}
		}
	}
	if n := contrast("#0b0b0e", "#fbbf24"); n < 4.5 {
		t.Errorf("dark on yellow has a contrast of %.1f", n)
	}
}

// A terminal with 16 colours shows the nearest ones, and the text must not end up
// in the colour behind it or close to it.
func TestStampsAreReadableWithFewColours(t *testing.T) {
	basic := strings.Fields("#000000 #cd0000 #00cd00 #cdcd00 #0000ee #cd00cd #00cdcd #e5e5e5 #7f7f7f #ff0000 #00ff00 #ffff00 #5c5cff #ff00ff #00ffff #ffffff")
	for _, theme := range Themes {
		l := newLook(theme).on(false, true)
		for name, s := range map[string]span{"stamp": l.stamp("PLAN"), "yellow stamp": l.waits("PLAN")} {
			var out bytes.Buffer
			w := *lipgloss.Writer
			w.Forward, w.Profile = &out, 3 // 16 colours
			if _, err := w.WriteString(s.style.Render(s.text)); err != nil {
				t.Fatal(err)
			}
			codes, _, _ := strings.Cut(strings.TrimPrefix(out.String(), "\x1b["), "m")
			if codes == "1;7" { // the terminal's own colours, turned over
				continue
			}
			front, back := "", ""
			for code := range strings.SplitSeq(codes, ";") {
				switch n, _ := strconv.Atoi(code); {
				case n >= 30 && n < 38:
					front = basic[n-30]
				case n >= 90 && n < 98:
					front = basic[n-82]
				case n >= 40 && n < 48:
					back = basic[n-40]
				case n >= 100 && n < 108:
					back = basic[n-92]
				}
			}
			if front == "" || back == "" {
				t.Errorf("%s, %s: %q", theme.Name, name, out.String())
			} else if n := contrast(front, back); n < 3 {
				t.Errorf("%s, %s: %s on %s has a contrast of %.1f", theme.Name, name, front, back, n)
			}
		}
	}
	for profile, few := range map[tea.ColorProfileMsg]bool{{Profile: 1}: true, {Profile: 2}: true, {Profile: 3}: true, {Profile: 4}: false, {Profile: 5}: false} {
		if fewColours(profile) != few {
			t.Errorf("%s: few is %v", profile, !few)
		}
	}
}

func TestColoursOfTheSharedParts(t *testing.T) {
	l, red, white := newLook(Themes[0]), "#e11d48", "#f4f4f5"

	names, under := l.tabRow([]tab{{"Plan", true}, {"Auto", false}})
	has(t, clip(20, names), "PLAN", white, "")
	has(t, clip(20, names), "AUTO", secondary, "")
	has(t, clip(20, under), "━━━━", red, "")
	has(t, clip(20, under), "────", lines, "")

	has(t, l.label("Targets"), "TARGETS", white, "")

	hint := l.help("Nothing is here. Press r to run one.", 60)[0]
	has(t, hint, "Nothing is here. ", secondary, "")
	has(t, hint, "▸", red, "")
	has(t, hint, " press r to run one.", white, "")

	has(t, l.between(), "│", red, "")
	for state, want := range map[string][2]string{"done": {"●", red}, "running": {"◆", attention}, "failed": {"!", attention}, "skipped": {"–", secondary}} {
		has(t, paint(4, nil, stepMark(l, state)), want[0], want[1], "")
	}

	bar := paint(10, nil, l.bar(10, 0.4)...)
	has(t, bar, "▓▓▓▓", red, "")
	has(t, bar, "╱╱╱╱╱╱", lines, "")
	for part, cells := range map[float64]int{0: 0, 0.001: 1, 0.999: 9, 1: 10, 3: 10} {
		if got := strings.Count(unstyled(paint(10, nil, l.bar(10, part)...)), "▓"); got != cells {
			t.Errorf("%v of a bar is %d cells, want %d", part, got, cells)
		}
	}

	box := l.flatBox([]string{paint(6, nil, span{"ab", l.plain}, span{"cd", l.dim})}, 2, lipgloss.Color(raised))
	if len(box) != 3 {
		t.Fatalf("%q", box)
	}
	for _, line := range box {
		if cellWidth(line) != 10 || strings.ContainsAny(unstyled(line), "│─╭") {
			t.Errorf("%q", line)
		}
		// Each piece of the line stands on the same background.
		on := false
		for _, part := range strings.Split(line, "\x1b[")[1:] {
			codes, words, _ := strings.Cut(part, "m")
			if strings.Contains(codes, ink(false, raised)) {
				on = true
			} else if codes == "" || codes == "0" {
				on = false
			}
			if words != "" && !on {
				t.Errorf("%q has no background in %q", words, line)
			}
		}
	}
	l.few = true // the background does not show, so a line does
	if box := l.flatBox([]string{"abcdef"}, 2, lipgloss.Color(raised)); !strings.HasPrefix(unstyled(box[0]), "┌") || cellWidth(box[1]) != 10 {
		t.Errorf("%q", box)
	}
}

// The chosen row has a sign and a stamp. In a pane without the keys it keeps only
// the sign, and what is excluded keeps its own sign and word.
func TestTheChosenRow(t *testing.T) {
	l := newLook(Themes[0])
	left, right := []span{{"× ", l.attention}, {"Db01.Acme.test", l.plain}}, []span{{"excluded", l.dim}}
	row := l.rowIn(40, true, true, left, right)
	has(t, row, " Db01.Acme.test ", "#ffffff", "#e11d48")
	has(t, row, "×", attention, "")
	if got := unstyled(row); !strings.HasPrefix(got, " › × Db01.Acme.test ") || !strings.Contains(got, "excluded") || cellWidth(got) != 40 {
		t.Errorf("%q", got)
	}
	row = l.rowIn(40, true, false, left, right)
	if got := unstyled(row); strings.Contains(row, "48;") || !strings.HasPrefix(got, " › × Db01.Acme.test ") {
		t.Errorf("%q", row)
	}
	row = l.rowIn(40, false, true, left, right)
	has(t, row, "Db01.Acme.test", secondary, "")
	if strings.Contains(unstyled(row), "›") {
		t.Errorf("%q", row)
	}
	has(t, l.rowIn(40, true, true, []span{{"[x] ", l.plain}, {"Hide keys", l.plain}}, nil), " Hide keys ", "#ffffff", "#e11d48")
}

func TestSignsThatEveryFontHas(t *testing.T) {
	l := newLook(Themes[0])
	for _, bare := range []bool{false, true} {
		l.bare = bare
		for _, sign := range []string{arrow, opens, over, waiting, usedCell, restCell} {
			if got := l.sign(sign); cellWidth(got) != cellWidth(sign) {
				t.Errorf("%q is not as wide as %q", got, sign)
			} else if bare && strings.ContainsAny(got, "▸↗◆▓╱") {
				t.Errorf("%q may be missing in a font", got)
			}
		}
	}
	shown := unstyled(l.todo("nothing here. ", "press r.", 40)[0] + paint(10, nil, l.bar(10, 0.5)...))
	if strings.ContainsAny(shown, "▸↗◆▓╱") {
		t.Errorf("%q", shown)
	}
}

// Without colours or symbols the words and the plain signs say it all.
func TestWithoutColoursAndSymbols(t *testing.T) {
	for _, bare := range []bool{false, true} {
		drive(t, func(t *testing.T, d *driver) {
			d.withAI()
			d.send(tea.ColorProfileMsg{Profile: 2}) // as NO_COLOR has it
			d.m.prefs.Plain = bare
			d.press("g", "down", "enter")
			d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
			d.answer("Enumerate the services on 10.0.0.5")
			d.press("y")
			d.soon()
			d.sees("RUN THIS?", "? waits for you", "10.0.0.5 ● in scope", "excluded")
			rows := strings.Split(d.text(), "\n")
			for what, want := range map[string]string{"the chosen target": "› ● 10.0.0.5", "what is excluded": "× 10.0.0.10"} {
				if !slices.ContainsFunc(rows, func(r string) bool { return strings.Contains(r, want) }) {
					t.Errorf("bare %v: %s does not show", bare, what)
				}
			}
			if bare && strings.ContainsAny(d.text(), "▸↗◆▓╱💀") {
				t.Errorf("a sign that may be missing:\n%s", d.text())
			}
			d.safe("a waiting step")
			d.press("m") // a box, and its edges show
			if !strings.Contains(d.text(), "┌") {
				t.Error("the box has no edges")
			}
			d.safe("the modes")
		})
	}
}

// Rogue's own labels change their case. Names and texts of others never do.
func TestNamesKeepTheirSpelling(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "8080 http TomCat FOR iOS"))
		d.press("y", "esc", "esc")
		f := app.FindingDraft{Title: "LogIn page of AcmeCRM", Summary: "The McDemo Page", Severity: "low", Host: "10.0.0.5", Port: 8080, Protocol: "tcp", Evidence: []int64{1}}
		if _, err := d.m.work.ws.SaveFinding(d.t.Context(), f); err != nil {
			t.Fatal(err)
		}
		d.run(d.m.work.reload(d.m))
		d.settle()
		d.choose("10.0.0.5")
		d.sees("acme-external", "TARGETS", "TomCat FOR iOS")
		for _, x := range []struct {
			name string
			want []string
		}{
			{"Findings", []string{"LogIn page of AcmeCRM", "The McDemo Page"}},
			{"Evidence", []string{"E-001", "TomCat FOR iOS"}},
			{"Graph", []string{"TomCat FOR iOS"}},
			{"Checklist", []string{"acme-external"}},
		} {
			d.choose(x.name)
			d.press("enter")
			d.sees(x.want...)
			for range 4 {
				d.press("esc")
			}
		}
	})
}
