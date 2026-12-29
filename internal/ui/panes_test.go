package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func (d *driver) click(x, y int) { d.send(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft}) }

// pull moves the pointer with the button down, and waits for the next frame.
func (d *driver) pull(x int) {
	d.send(tea.MouseMotionMsg{X: x, Y: 10, Button: tea.MouseLeft})
	time.Sleep(dragFrame)
	d.settle()
}

func (d *driver) letGo(x int) { d.send(tea.MouseReleaseMsg{X: x, Y: 10, Button: tea.MouseLeft}) }

// saved is what the settings say about the panes.
func (d *driver) saved() (left, right, list int) {
	d.t.Helper()
	p, err := d.world.App.Preferences()
	if err != nil {
		d.t.Fatal(err)
	}
	return int(p.Left), int(p.Right), int(p.List)
}

func (d *driver) now() Layout { return d.m.work.layout(d.m, d.m.w, d.m.h) }

// exact checks that the screen fills the window, no more and no less.
func (d *driver) exact(what string) {
	d.t.Helper()
	lines := strings.Split(d.m.draw(), "\n")
	if len(lines) != d.m.h {
		d.t.Fatalf("%s: %d lines, not %d", what, len(lines), d.m.h)
	}
	for i, line := range lines {
		if n := cellWidth(line); n != d.m.w {
			d.t.Fatalf("%s: line %d is %d cells wide, not %d:\n%s", what, i+1, n, d.m.w, unstyled(line))
		}
	}
}

func TestWishedWidthsStayInTheirLimits(t *testing.T) {
	for w := minWidth; w <= 220; w++ {
		for _, wish := range []widths{{}, {left: 1}, {left: 18}, {left: 55}, {left: 999}, {right: 30}, {right: 999}, {left: 999, right: 999}, {left: 18, right: 30}, {left: 60, right: 60}} {
			for _, right := range []bool{false, true} {
				l := wish.layOut(w, 30, right)
				sum := l.Centre.W
				if !l.OnePane {
					sum += l.Left.W + 1
				}
				if right && !l.RightIsOver {
					sum += l.Right.W + 1
				}
				if sum != w || l.Centre.W < leastCentre || l.Left.W < leastLeft || right && (l.Right.W < leastRight || l.Right.X+l.Right.W != w) {
					t.Fatalf("%d, %+v, right %v: %+v", w, wish, right, l)
				}
				if l.OnePane {
					if usual := layOut(w, 30, right); l != usual {
						t.Fatalf("%d, %+v: one pane has nothing to resize: %+v", w, wish, l)
					}
				} else if right && l.RightIsOver && w-l.Right.W-1 < leastBelow {
					t.Fatalf("%d, %+v: too little is left below: %+v", w, wish, l)
				}
			}
		}
	}
	// A wish that does not fit now counts again later.
	wish := widths{left: 50, right: 60}
	for _, x := range []struct{ w, left, right int }{{160, 50, 60}, {130, 50, 38}, {110, 38, 30}, {90, 49, 60}, {80, 39, 59}, {160, 50, 60}} {
		if l := wish.layOut(x.w, 30, true); l.Left.W != x.left || l.Right.W != x.right {
			t.Errorf("at %d: %d and %d, not %d and %d", x.w, l.Left.W, l.Right.W, x.left, x.right)
		}
	}
}

func TestDraggingTheLinesBetweenPanes(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.assist()
		before := d.now()
		if before.Left.W != 30 || before.Right.W != 40 {
			t.Fatalf("%+v", before)
		}
		// Clicks that do not hit a line, or not with the left button, do nothing.
		d.click(29, 10)
		d.pull(50)
		d.letGo(50)
		d.click(30, 1) // the header
		d.pull(50)
		d.letGo(50)
		d.click(30, 43) // the footer
		d.pull(50)
		d.letGo(50)
		d.send(tea.MouseClickMsg{X: 30, Y: 10, Button: tea.MouseRight})
		d.pull(50)
		d.click(30, 10) // held, and let go where it was
		d.letGo(30)
		if d.now() != before || d.m.wide != (widths{}) {
			t.Fatalf("something moved: %+v", d.now())
		}

		plain := d.m.draw()
		d.click(30, 10)
		if held := d.m.draw(); held == plain || unstyled(held) != unstyled(plain) {
			t.Error("the held line does not show that it is held")
		}
		d.pull(45)
		if got := d.now(); got.Left.W != 45 || got.Right.W != 40 {
			t.Fatalf("%+v", got)
		}
		d.exact("while dragging")
		d.pull(2)
		if got := d.now(); got.Left.W != leastLeft {
			t.Fatalf("narrower than allowed: %+v", got)
		}
		d.pull(150)
		if got := d.now(); got.Centre.W != leastCentre || got.Right.W != leastRight {
			t.Fatalf("the middle was squeezed: %+v", got)
		}
		d.pull(36)
		if l, r, _ := d.saved(); l != 0 || r != 0 {
			t.Fatalf("it was saved while the line was held: %d, %d", l, r)
		}
		d.letGo(36)
		if l, r, _ := d.saved(); l != 36 || r != 0 {
			t.Fatalf("saved %d and %d", l, r)
		}
		if got := d.now(); got.Left.W != 36 || got.Right.W != 40 {
			t.Fatalf("%+v", got)
		}

		// It is saved once. What comes after that does not write again.
		if err := d.world.App.SetPreferences(func(p *app.Preferences) { p.Left = 77 }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		d.settle()
		d.pull(60) // nothing is held any more
		if l, _, _ := d.saved(); l != 77 {
			t.Fatalf("it was saved again: %d", l)
		}

		// The line of the agent's pane, let go outside of the window.
		d.click(d.now().Right.X-1, 10)
		d.pull(100)
		if got := d.now(); got.Right.W != 59 {
			t.Fatalf("%+v", got)
		}
		d.letGo(-3)
		if got := d.now(); got.Right.W != 160-2-36-leastCentre || d.m.held != noEdge {
			t.Fatalf("%+v", got)
		}
		_, r, _ := d.saved()
		if r != d.now().Right.W {
			t.Errorf("saved %d", r)
		}
	})
}

// Of many motions within one frame only the newest moves the line, and the ones
// between cost no picture.
func TestOnlyTheNewestMotionCounts(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.m.View()
		d.click(30, 10)
		first := d.m.View()
		for x := 31; x <= 60; x++ {
			d.send(tea.MouseMotionMsg{X: x, Y: 10, Button: tea.MouseLeft})
			if x > 31 && (!d.m.same || d.m.now() != 31) {
				t.Fatalf("at %d the line stands at %d", x, d.m.now())
			}
		}
		if d.m.View().Content == first.Content {
			t.Error("the first motion does not show")
		}
		time.Sleep(dragFrame)
		d.settle()
		if d.m.now() != 60 {
			t.Fatalf("the line stands at %d", d.m.now())
		}
		if d.m.View().Content != d.m.draw() {
			t.Error("the picture is an old one")
		}
		d.letGo(61)
		if l, _, _ := d.saved(); l != 61 {
			t.Errorf("saved %d", l)
		}
	})
}

func (m *Model) now() int { return m.work.layout(m, m.w, m.h).Left.W }

func TestWhatInterruptsADrag(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		at := 30
		for name, stop := range map[string]func(){
			"a popup":             func() { d.press("?") },
			"a popup by itself":   func() { d.send(then(func(m *Model) tea.Cmd { return m.ask(question{title: "Really?"}) })) },
			"a window resized":    func() { d.size(150, 40) },
			"another screen":      func() { d.send(then(func(m *Model) tea.Cmd { m.screen = &jobs{}; return nil })) },
			"a key":               func() { d.press("down") },
			"a button that is up": func() { d.send(tea.MouseMotionMsg{X: 90, Y: 10}) },
		} {
			d.click(at, 10)
			at++
			d.pull(at)
			if d.m.held != leftEdge {
				t.Fatalf("%s: nothing is held", name)
			}
			stop()
			if d.m.held != noEdge {
				t.Fatalf("%s does not end the drag", name)
			}
			d.pull(70)
			if l, _, _ := d.saved(); d.m.wide.left != at || l != at {
				t.Errorf("%s: %d, and saved %d, not %d", name, d.m.wide.left, l, at)
			}
			d.m.popups, d.m.screen = nil, d.m.work
			d.size(160, 45)
		}
	})
}

func TestTheKeysForTheWidths(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.assist()
		check := func(what string, left, right int) {
			t.Helper()
			if got := d.now(); got.Left.W != left || got.Right.W != right {
				t.Fatalf("%s: %d and %d, not %d and %d", what, got.Left.W, got.Right.W, left, right)
			}
			d.exact(what)
		}
		d.press(">", ">")
		check("the list is wider", 34, 40)
		d.press("<")
		check("the list is narrower", 32, 40)
		if l, _, _ := d.saved(); l != 0 {
			t.Fatal("each step was saved")
		}
		time.Sleep(keepAfter)
		d.settle()
		if l, _, _ := d.saved(); l != 32 {
			t.Fatalf("saved %d", l)
		}
		d.press("tab")
		if !d.m.work.inCentre {
			t.Fatal("the middle does not have the keys")
		}
		d.press(">")
		check("the middle is wider", 30, 40)
		for range 8 {
			d.press(">")
		}
		check("the middle takes from the other side too", 18, 36)
		d.press("<")
		check("the middle is narrower", 20, 36)
		d.press("tab", "<")
		check("the agent is narrower", 20, 34)
		for range 10 {
			d.press("<")
		}
		check("the agent keeps something", 20, leastRight)
		d.sees("This pane is as narrow as it gets.")
		d.press("=")
		check("all as usual", 30, 40)
		time.Sleep(keepAfter)
		d.settle()
		if l, r, _ := d.saved(); l != 0 || r != 0 {
			t.Errorf("saved %d and %d", l, r)
		}

		// The mouse can be off, and the keys still work.
		d.m.prefs.NoMouse = true
		if d.m.View().MouseMode != tea.MouseModeNone {
			t.Error("the mouse is on")
		}
		d.press(">")
		check("without a mouse", 30, 42)

		// Not while somebody types.
		d.press("shift+tab", "shift+tab", "/")
		d.write("<=>")
		if d.m.work.filter.text() != "<=>" {
			t.Errorf("%q", d.m.work.filter.text())
		}
		check("typing", 30, 42)
		d.press("esc", "a")
		d.write(">>")
		check("typing in a popup", 30, 42)
		d.press("esc")

		// Below 80 columns there is one pane.
		d.size(70, 30)
		wish := d.m.wide
		d.press("<", ">", "=")
		d.click(30, 10)
		d.pull(40)
		if d.m.wide != wish || d.m.held != noEdge {
			t.Errorf("one pane was resized: %+v", d.m.wide)
		}
		d.size(100, 30)
		for !d.m.work.toRight {
			d.press("tab")
		}
		if got := d.now(); !got.RightIsOver || got.Right.W != 42 {
			t.Fatalf("%+v", got)
		}
		d.click(d.now().Right.X-1, 10)
		d.pull(0)
		d.letGo(0)
		if got := d.now(); got.Right.W != 100-1-leastBelow {
			t.Errorf("the overlay leaves too little: %+v", got)
		}
		d.exact("a wide overlay")
	})
}

// The last key counts even if Rogue closes right after it.
func TestWidthsAreRemembered(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.press(">", ">", ">")
		d.exit()
		if l, _, _ := d.saved(); l != 36 {
			t.Fatalf("saved %d", l)
		}
		d.launch("")
		d.press("enter")
		if d.m.now() != 36 {
			t.Errorf("the list is %d wide", d.m.now())
		}
		d.size(90, 30)
		d.size(60, 20)
		d.size(110, 30)
		d.size(160, 45)
		if d.m.now() != 36 || d.m.wide.left != 36 {
			t.Error("a small window changed the wish")
		}
	})
}

func TestWidthsThatMakeNoSense(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.exit()
		file := filepath.Join(os.Getenv("ROGUE_HOME"), "settings.json")
		for _, bad := range []string{`"wide"`, `-4`, `3`, `99999999999999999999999`, `31.5`, `1e2`, `null`, `[30]`, `{"a":1}`, `true`, `5000`} {
			if err := os.WriteFile(file, []byte(`{"setup":"done","no_symbols":true,"left_width":`+bad+`,"right_width":`+bad+`,"list_width":`+bad+`}`), 0o600); err != nil {
				t.Fatal(err)
			}
			d.launch("")
			d.press("enter")
			if d.m.wide != (widths{}) || d.m.now() != 30 {
				t.Errorf("%s counts as %+v", bad, d.m.wide)
			}
			if !d.m.prefs.Plain {
				t.Errorf("%s costs the other settings", bad)
			}
			d.exit()
		}
		d.launch("")
	})
}

func TestEveryLineFitsAtEveryWidth(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.assist()
		d.importFile(apptest.NmapXML("10.0.0.5", "80 http "+strings.Repeat("中文 ", 40), "443 https nginx"))
		d.press("y", "esc", "esc")
		for _, w := range []int{60, 79, 80, 81, 99, 109, 110, 111, 133, 160, 201} {
			for _, h := range []int{20, 31} {
				d.m.w, d.m.h = w, h
				for _, wish := range []widths{{}, {18, 30, 18}, {33, 41, 29}, {52, 37, 44}, {19, 85, 90}, {900, 900, 900}} {
					d.m.wide = wish
					for _, right := range []bool{false, true} {
						for _, compact := range []bool{false, true} {
							d.m.work.toRight, d.m.prefs.Compact = right, compact
							d.m.screen = d.m.work
							d.exact("the main screen")
							d.m.screen = &evidence{chosen: 1}
							d.exact("evidence")
						}
					}
				}
			}
		}
		d.m.wide, d.m.prefs.Compact, d.m.screen = widths{}, false, d.m.work
	})
}

func TestTheListBesideEvidence(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.press("y")
		width := func() int { n, _ := d.m.wide.listWidth(d.m.w); return n }
		d.click(37, 10)
		d.pull(50)
		d.letGo(50)
		if _, _, l := d.saved(); width() != 50 || l != 50 {
			t.Fatalf("%d, saved %d", width(), l)
		}
		d.press(">") // the text has the keys
		if width() != 48 {
			t.Errorf("%d", width())
		}
		d.press("esc", ">")
		if width() != 50 {
			t.Errorf("%d", width())
		}
		d.send(tea.MouseWheelMsg{X: 45, Y: 10, Button: tea.MouseWheelDown})
		if e := d.m.screen.(*evidence); e.inText {
			t.Error("the wheel over the list scrolls the text")
		}
		d.press("=")
		if width() != 37 {
			t.Errorf("%d", width())
		}
	})
}

func TestResizedPanes(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.withAI()
		d.assist()
		d.click(30, 10)
		d.pull(24)
		d.letGo(24)
		d.click(d.now().Right.X-1, 10)
		d.pull(99)
		d.letGo(99)
		d.press("tab", "tab")
		d.picture("panes")
	})
}
