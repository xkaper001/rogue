package ui

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// ownOutput runs a command of the operator that prints text, and opens what it
// saved. Rogue does not know the format of such output.
func (d *driver) ownOutput(command, text string) *evidence {
	d.t.Helper()
	d.world.Answer(command, text)
	d.run(d.m.runCommand(command))
	d.settle()
	if len(d.world.Started()) == 0 {
		d.press("y")
	}
	d.press("enter")
	for range 6 {
		if d.m.top() != nil {
			d.press("y")
		}
	}
	d.soon()
	d.run(d.m.showEvidence(d.m.work.snap.Evidence[0].Number))
	d.settle()
	e, ok := d.m.screen.(*evidence)
	if !ok {
		d.t.Fatalf("no evidence:\n%s", d.text())
	}
	return e
}

const findingJSON = `{"template-id":"tomcat-manager","info":{"name":"Tomcat Manager","severity":"info","tags":["apache","tomcat"]},"matched-at":"http://10.0.0.5:8080/manager/html","status":401,"size":12345678901234567890}`

func TestLaidOutXML(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(strings.Replace(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Apache Tomcat"), `<nmaprun scanner="nmap"`, `<nmaprun scanner="nmap" args="nmap -sV -sC --exclude 10.0.0.10 --max-rate 300 -oX - 10.0.0.0/24 app.acme.test" version="7.95"`, 1))
		d.press("y")
		e := d.m.screen.(*evidence)
		if e.view() != readerView || !slices.Equal(e.views(), []string{readerView, laidView, originalView, aiView}) {
			t.Fatalf("%s of %v", e.view(), e.views())
		}
		d.press("tab")
		d.sees(`<address addr="10.0.0.5" addrtype="ipv4"/>`, "Only the layout was changed", "tcp", "Apache Tomcat")
		d.hides("Original saved and unchanged")
		d.press("down", "down", "down")
		d.picture("evidence-xml")

		// Search, the marked line, and copying.
		d.press("/")
		d.write("APACHE tom")
		d.press("enter")
		d.sees("match 1 of 1")
		if got := e.lineAt(e.line); got != `<service name="http" product="Apache Tomcat"/>` {
			t.Errorf("the marked line is %q", got)
		}
		d.press("c")
		d.sees("The line was sent to your clipboard.")
		d.press("esc", "f")
		d.sees("What’s the problem?")
		d.press("esc")
	})
}

func TestLaidOutJSON(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		e := d.ownOutput("curl http://10.0.0.5/findings", findingJSON+"\n"+`{"template-id":"tech-detect"}`+"\n")
		// Rogue did not understand it, so the layout is what helps most.
		if e.view() != laidView {
			t.Fatalf("%s is open:\n%s", e.view(), d.text())
		}
		d.sees(`"template-id": "tomcat-manager",`, `"severity": "info",`, `"size": 12345678901234567890`, `"template-id": "tech-detect"`)
		d.picture("evidence-json")
		d.press("tab")
		d.sees(`{"template-id":"tomcat-manager","info"`, "Original saved and unchanged")
		if got := strings.Join(e.doc.Original, "\n"); got != findingJSON+"\n"+`{"template-id":"tech-detect"}` {
			t.Errorf("the original is %q", got)
		}
		d.press("tab")
		d.sees("Word for word what the AI gets")

		// The choice stays for the next item, also where nothing is laid out.
		d.press("tab", "tab")
		if e.view() != laidView {
			t.Fatal(e.view())
		}
		d.importFile("Gobuster v3.6\n/admin (Status: 200) [Size: 10]\n")
		d.press("esc")
	})
}

func TestNoViewForWhatIsNoDocument(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		e := d.ownOutput("curl http://10.0.0.5/", findingJSON[:80])
		if slices.Contains(e.views(), laidView) || e.view() != readerView {
			t.Errorf("%v, and %s is open", e.views(), e.view())
		}
		d.sees(`{"template-id":"tomcat-manager"`, "Original saved and unchanged")
		d.hides(laidView)
		for _, want := range []string{originalView, aiView, readerView} {
			if d.press("tab"); e.view() != want {
				t.Errorf("%s, not %s", e.view(), want)
			}
		}
		for _, want := range []string{aiView, originalView} {
			if d.press("shift+tab"); e.view() != want {
				t.Errorf("back to %s, not %s", e.view(), want)
			}
		}
	})
}

// Every part of a line that is taller than the screen can be reached, and
// nothing in it can do anything to the terminal.
func TestALongLineLosesNothing(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		words := make([]string, 900)
		for i := range words {
			words[i] = "word" + itoa(i)
		}
		long := strings.Join(words, " ") + " needle \u202e \u4e2d\u6587" + strings.Repeat("\u4e2d", 700) + " the end"
		text, err := json.Marshal(map[string]any{"a": 1, "long": long, "z": strings.Repeat("e\u0301 \U0001F480 ", 300)})
		if err != nil {
			t.Fatal(err)
		}
		e := d.ownOutput("curl http://10.0.0.5/long", string(text))
		d.safe("laid out")
		d.size(100, 30)
		d.press("down", "down")
		seen := map[string]bool{}
		note := func() {
			for _, w := range strings.Fields(strings.ReplaceAll(d.text(), "│", " ")) {
				seen[w] = true
			}
		}
		for range 400 {
			if note(); e.line != 2 {
				break
			}
			d.press("down")
		}
		if e.line != 3 {
			t.Fatalf("line %d is marked", e.line)
		}
		for _, w := range append(words[1:], `"word0`, "needle", `\u202e`, "end\",") {
			if !seen[w] {
				t.Fatalf("%s was never on the screen", w)
			}
		}
		d.safe("further down")
		d.size(100, 30)
		d.press("up", "pgdown", "pgdown")
		if e.line != 2 || e.row != 20 {
			t.Errorf("line %d, row %d", e.line, e.row)
		}
		d.press("end")
		d.exact("at the end")
		if e.line != 4 {
			t.Errorf("end goes to line %d", e.line)
		}
		d.press("home", "/")
		d.write("needle")
		d.press("enter")
		d.sees("needle", "match 1 of 1")
		d.exact("after a search")
		d.press("n", "N")
		d.sees("needle")
	})
}

func TestBreakLine(t *testing.T) {
	for _, x := range []struct {
		text        string
		first, rest int
		want        []string
	}{
		{"", 5, 5, []string{""}},
		{"abc", 5, 5, []string{"abc"}},
		{"abcdefgh", 5, 2, []string{"abcde", "fg", "h"}},
		{"aaa bbb ccc", 8, 8, []string{"aaa bbb ", "ccc"}},
		{"a bcdefghij", 6, 6, []string{"a bcde", "fghij"}},
		{"中文中文", 5, 5, []string{"中文", "中文"}},
		{"ab中文", 3, 3, []string{"ab", "中", "文"}},
		{"abe\u0301cd", 3, 3, []string{"abe\u0301", "cd"}},
	} {
		var got []string
		from := 0
		for _, end := range breakLine(x.text, x.first, x.rest) {
			got = append(got, x.text[from:end])
			from = end
		}
		if !slices.Equal(got, x.want) {
			t.Errorf("%q: %q, not %q", x.text, got, x.want)
		}
	}
}

func TestHitsIn(t *testing.T) {
	text := "Éa needle NEEDLE"
	for _, x := range []struct {
		from, to int
		want     [][2]int
	}{{0, len(text), [][2]int{{4, 10}, {11, 17}}}, {6, 8, [][2]int{{4, 10}}}, {12, 17, [][2]int{{11, 17}}}} {
		if got := hitsIn(text, x.from, x.to, "needle"); !slices.Equal(got, x.want) {
			t.Errorf("%d to %d: %v", x.from, x.to, got)
		}
	}
	line := app.LaidLine{Text: "needle", Parts: []app.Part{{End: 3, Kind: app.NamePart}, {End: 6, Kind: app.ValuePart}}}
	joined := ""
	for _, s := range newLook(Themes[0]).laidSpans(line, 0, 6, "edl") {
		joined += s.text + "|"
	}
	if joined != "ne|e|dl|e|" {
		t.Error(joined)
	}
}
