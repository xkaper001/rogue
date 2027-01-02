package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// menu is the open run dialog.
func (d *driver) menu() *runMenu {
	d.t.Helper()
	for _, p := range d.m.popups {
		if r, ok := p.(*runMenu); ok {
			return r
		}
	}
	d.t.Fatalf("the run dialog is not open:\n%s", d.text())
	return nil
}

// runBox is the text inside the dialog, and where the dialog is. It draws the
// dialog with the thin edge of a terminal without colours, which takes the same
// place as the flat box.
func (d *driver) runBox() (lines []string, at string) {
	d.t.Helper()
	few := d.m.few
	d.m.few = true
	screen := unstyled(d.m.draw())
	d.m.few = few
	x, top := -1, 0
	for i, line := range strings.Split(screen, "\n") {
		cells := []rune(line)
		if x < 0 {
			if x = slices.Index(cells, '┌'); x >= 0 {
				top = i
			}
			continue
		}
		if cells[x] == '└' {
			return lines, fmt.Sprint(x, top, slices.Index(cells, '┘'), i)
		}
		end := x + 1
		for j := x + 1; j < len(cells); j++ {
			if cells[j] == '│' {
				end = j
			}
		}
		lines = append(lines, strings.TrimSpace(string(cells[x+1:end])))
	}
	d.t.Fatalf("there is no box:\n%s", d.text())
	return nil, ""
}

// raw sends a key and looks at the screen before anything answers it.
func (d *driver) raw(k tea.KeyPressMsg) {
	_, cmd := d.m.Update(k)
	d.run(cmd)
	d.m.draw()
}

func (d *driver) runOnName() {
	d.world.Name("app.acme.test", "10.0.0.5")
	d.create()
	d.choose("app.acme.test")
	d.press("r", "y")
	d.sees("Run on app.acme.test")
}

func TestTheRunDialogHoldsStill(t *testing.T) {
	for _, size := range sizes {
		t.Run(size.name, func(t *testing.T) {
			drive(t, func(t *testing.T, d *driver) {
				d.runOnName()
				d.size(size.w, size.h)
				_, first := d.runBox()
				keep := func(what string) []string {
					t.Helper()
					lines, at := d.runBox()
					if at != first {
						t.Fatalf("%s: the box is at %s, not at %s:\n%s", what, at, first, d.text())
					}
					if !strings.HasPrefix(lines[0], "Run on app.acme.test") || !strings.HasSuffix(lines[len(lines)-1], "esc close") {
						t.Fatalf("%s: the title or the keys moved:\n%s", what, d.text())
					}
					d.exact(what)
					return lines
				}
				r := d.menu()
				facts := map[string]int{}
				look := func(what string) {
					t.Helper()
					lines := keep(what)
					if r.check == nil || r.actions[r.at].Unavailable != "" {
						return
					}
					for _, name := range []string{"reaches", "runs on", "time"} {
						at := slices.IndexFunc(lines, func(s string) bool { return strings.HasPrefix(s, name) })
						if at < 0 && size.name != "small" {
							t.Fatalf("%s: %s is not there:\n%s", what, name, d.text())
						}
						if old, ok := facts[name]; ok && old != at && size.name != "small" {
							t.Errorf("%s: %s went from line %d to %d:\n%s", what, name, old, at, d.text())
						}
						facts[name] = at
					}
				}
				for i := range r.actions {
					name := r.actions[r.at].Title
					look(name)
					if r.check != nil {
						d.raw(named["e"])
						d.press("e")
						keep("editing " + name)
						d.sees(name)
						d.raw(tea.KeyPressMsg{Code: 'x', Text: "x"})
						keep("written in " + name)
						d.press("enter")
						keep("checked again " + name)
						d.press("esc")
						keep("back at " + name)
						if r.at != i || r.own != nil {
							t.Fatalf("back at %d, not %d", r.at, i)
						}
					}
					d.raw(named["down"])
					keep("just left " + name)
					d.settle()
				}
				if d.press("enter"); r.own == nil {
					t.Fatal("the last action is not the own command")
				}
				keep("an own command")
				for _, k := range "curl http://10.0.0.10/" {
					d.raw(tea.KeyPressMsg{Code: k, Text: string(k)})
					keep("writing")
				}
				d.press("enter")
				keep("a refusal")
				d.sees("Blocked: 10.0.0.10 is excluded")
				d.press("esc")
				keep("back at the end")
				if r.at != len(r.actions)-1 {
					t.Errorf("back at %d", r.at)
				}
				if n := len(d.world.Started()); n > 0 {
					t.Errorf("%d commands ran", n)
				}
			})
		})
	}
}

// With a slow check, nothing of the action before may stand below the new one,
// and Enter must not run anything.
func TestAnOldCheckIsNeverShownForANewAction(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.runOnName()
		r := d.menu()
		if r.check == nil {
			t.Fatal("nothing was checked")
		}
		old := r.check.Command
		d.sees(strings.Fields(old)[0], "reaches")
		d.world.Slow(time.Second)
		quiet := func(what string, checking bool) {
			t.Helper()
			lines, _ := d.runBox()
			f := r.frame(d.m.h)
			below := lines[1+f.gap+f.list+1 : len(lines)-2]
			for _, line := range below {
				if line != "" && (!checking || line != "Checking…") {
					t.Fatalf("%s: %q stands there while the check runs:\n%s", what, line, d.text())
				}
			}
			if got := strings.Contains(d.text(), "Checking…"); got != checking {
				t.Fatalf("%s: Checking is %v:\n%s", what, got, d.text())
			}
		}
		d.raw(named["down"])
		quiet("at once", false)
		if !strings.Contains(d.text(), "› "+r.actions[r.at].Title) {
			t.Fatalf("the new action is not chosen:\n%s", d.text())
		}
		d.raw(named["enter"])
		quiet("enter at once", false)
		time.Sleep(149 * time.Millisecond)
		d.settle()
		quiet("a quick check does not blink", false)
		time.Sleep(time.Millisecond)
		d.settle()
		quiet("a slow one says so", true)
		if r.actions[r.at].Kind == r.actions[0].Kind {
			t.Fatal("it is still the first action")
		}
		d.press("enter", "enter")
		quiet("enter while it runs", true)
		if len(d.world.Started()) > 0 || len(d.m.popups) != 1 {
			t.Fatalf("Enter did something: %q\n%s", d.world.Started(), d.text())
		}
		time.Sleep(time.Second)
		d.settle()
		if r.check == nil || r.check.Command == old {
			t.Fatalf("the new check is not there: %+v", r.check)
		}
		// It came, but nobody saw it yet.
		if r.drawn == r.check {
			t.Fatal("it was drawn already")
		}
		d.m.Update(named["enter"])
		if len(d.m.popups) != 1 {
			t.Fatal("Enter took a check that was not on the screen yet")
		}
		d.m.draw()
		d.world.Slow(0)
		d.press("enter")
		if len(d.m.popups) < 2 && len(d.world.Started()) == 0 {
			t.Fatalf("Enter does nothing any more:\n%s", d.text())
		}
	})
}

func TestOnlyTheNewestCheckGoesOn(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.runOnName()
		r := d.menu()
		d.world.Slow(time.Minute)
		looked, moves := len(d.world.Lookups()), 0
		for range 4 {
			for _, k := range []string{"down", "up"} {
				d.raw(named[k])
				d.settle()
				moves++
			}
		}
		now := len(d.world.Lookups()) - looked
		if now != moves || d.world.Left() != moves-1 {
			t.Fatalf("%d lookups for %d moves, %d stopped", now, moves, d.world.Left())
		}
		if r.check != nil {
			t.Fatal("an old answer counts")
		}
		// What is written makes the check invalid, and ends it.
		d.world.Slow(0)
		d.press("down", "e")
		d.world.Slow(time.Minute)
		d.write("a")
		d.press("enter")
		left := d.world.Left()
		d.raw(tea.KeyPressMsg{Code: 'b', Text: "b"})
		d.settle()
		if r.check != nil || r.checking || d.world.Left() != left+1 {
			t.Errorf("writing does not stop the check: %v, %d", r.checking, d.world.Left()-left)
		}
		d.press("enter")
		d.send(tea.PasteMsg{Content: "y"})
		if r.check != nil || r.checking || d.world.Left() != left+2 {
			t.Errorf("pasting does not stop the check: %v, %d", r.checking, d.world.Left()-left)
		}
		d.press("enter", "esc", "esc")
		if len(d.m.popups) != 0 || d.world.Left() != left+4 {
			t.Errorf("closing does not stop the check: %d", d.world.Left()-left)
		}
	})
}

func TestTheLowerHalfScrolls(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.size(60, 20)
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		words := make([]string, 0, 40)
		for i := range 40 {
			words = append(words, "http://10.0.0."+itoa(i+20)+"/")
		}
		d.write("curl " + strings.Join(words, " "))
		d.press("enter")
		_, at := d.runBox()
		wheel := func(b tea.MouseButton, y int) { d.send(tea.MouseWheelMsg{X: 20, Y: y, Button: b}) }
		d.sees("curl http", "read on")
		wheel(tea.MouseWheelDown, 12)
		d.sees("lines 2–")
		wheel(tea.MouseWheelDown, 3) // in a field there is nothing else to scroll
		d.sees("lines 3–")
		wheel(tea.MouseWheelUp, 12)
		wheel(tea.MouseWheelUp, 12)
		wheel(tea.MouseWheelUp, 12)
		d.sees("lines 1–")
		d.press("pgdown")
		d.hides("lines 1–")
		for range 20 {
			d.press("pgdown")
		}
		d.sees("time", "enter run")
		if _, now := d.runBox(); now != at {
			t.Errorf("the box moved from %s to %s", at, now)
		}
		d.press("esc")

		d.size(100, 30)
		d.press("r")
		r := d.menu()
		wheel(tea.MouseWheelDown, 6)
		if r.at != 1 {
			t.Errorf("the wheel over the list chose %d", r.at)
		}
		wheel(tea.MouseWheelDown, 20)
		if r.at != 1 {
			t.Errorf("the wheel below the list chose %d", r.at)
		}
	})
}

func TestRunDialogWhileChecking(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.runOnName()
		d.world.Slow(time.Hour)
		d.press("down")
		time.Sleep(time.Second)
		d.settle()
		d.picture("run-checking")
		d.world.Slow(0)
		d.press("up", "down")
		d.picture("run-checked")
	})
}
