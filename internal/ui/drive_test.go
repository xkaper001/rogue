package ui

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

var update = flag.Bool("update", false, "write the saved screens again")

func TestMain(m *testing.M) {
	flag.Parse()
	time.Local = time.UTC
	os.Exit(m.Run())
}

// driver plays the part of Bubble Tea and of the person at the keyboard. Time
// is fake, so every picture is the same on each run.
type driver struct {
	t     *testing.T
	world *apptest.World
	m     *Model
	msgs  chan tea.Msg
	done  chan struct{}
	quit  bool
	sudo  strings.Builder // what was said before sudo asked for a password
}

// drive runs a test in a bubble with a fake clock.
func drive(t *testing.T, f func(*testing.T, *driver)) {
	w := apptest.New(t)
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(10*time.Hour + 24*time.Minute) // the fake clock starts at midnight
		d := &driver{t: t, world: w}
		d.launch("")
		defer d.exit()
		f(t, d)
	})
}

func (d *driver) launch(open string) {
	d.m = New(d.world.App, Options{NoAnim: true, Open: open})
	d.m.exec = func(c tea.ExecCommand, cb tea.ExecCallback) tea.Cmd {
		return func() tea.Msg {
			c.SetStdout(&d.sudo)
			return cb(c.Run())
		}
	}
	d.msgs, d.done, d.quit = make(chan tea.Msg), make(chan struct{}), false
	d.run(d.m.Init())
	d.size(160, 45)
}

// exit quits, whatever is open.
func (d *driver) exit() {
	if !d.quit {
		d.press("ctrl+c")
		if !d.quit {
			d.press("ctrl+c")
		}
	}
	if !d.quit {
		d.t.Error("ctrl+c twice did not quit")
	}
	close(d.done)
	time.Sleep(time.Minute) // lets every timer run out
}

func (d *driver) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msgs, done := d.msgs, d.done // of this program, not of a later one
	go func() {
		msg := cmd()
		select {
		case msgs <- msg:
		case <-done:
		}
	}()
}

// settle handles everything that happens without waiting for the clock.
func (d *driver) settle() {
	for {
		synctest.Wait()
		select {
		case msg := <-d.msgs:
			switch msg := msg.(type) {
			case nil:
			case tea.BatchMsg:
				for _, c := range msg {
					d.run(c)
				}
			case tea.QuitMsg:
				d.quit = true
			default:
				_, cmd := d.m.Update(msg)
				d.run(cmd)
			}
		default:
			return
		}
	}
}

func (d *driver) send(msg tea.Msg) {
	_, cmd := d.m.Update(msg)
	d.run(cmd)
	d.settle()
	d.m.draw() // as Bubble Tea does after every message
}

func (d *driver) size(w, h int) { d.send(tea.WindowSizeMsg{Width: w, Height: h}) }

var named = map[string]tea.KeyPressMsg{
	"enter": {Code: tea.KeyEnter}, "esc": {Code: tea.KeyEscape}, "tab": {Code: tea.KeyTab}, "shift+tab": {Code: tea.KeyTab, Mod: tea.ModShift}, "up": {Code: tea.KeyUp}, "down": {Code: tea.KeyDown},
	"left": {Code: tea.KeyLeft}, "right": {Code: tea.KeyRight}, "space": {Code: ' ', Text: " "}, "pgup": {Code: tea.KeyPgUp}, "pgdown": {Code: tea.KeyPgDown}, "end": {Code: tea.KeyEnd}, "home": {Code: tea.KeyHome},
}

func (d *driver) press(keys ...string) {
	for _, k := range keys {
		time.Sleep(settle)
		msg, ok := named[k]
		if rest, ctrl := strings.CutPrefix(k, "ctrl+"); ctrl {
			msg = tea.KeyPressMsg{Code: rune(rest[0]), Mod: tea.ModCtrl}
		} else if !ok {
			msg = tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
		}
		d.send(msg)
	}
}

func (d *driver) write(s string) {
	for _, r := range s {
		d.send(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

// answer writes a line and presses enter.
func (d *driver) answer(s string) { d.write(s); d.press("enter") }

func (d *driver) text() string {
	lines := strings.Split(unstyled(d.m.draw()), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return strings.Join(lines, "\n") + "\n"
}

func (d *driver) sees(want ...string) {
	d.t.Helper()
	got := d.text()
	flat := strings.Join(strings.Fields(strings.NewReplacer("│", " ", "\n", " ").Replace(got)), " ")
	// A sentence may go on below in its own pane, with other panes beside it.
	panes := map[int][]string{}
	for _, line := range strings.Split(got, "\n") {
		for i, part := range strings.Split(line, "│") {
			panes[i] = append(panes[i], strings.Fields(part)...)
		}
	}
	// An open box has no edges to split at, so its own lines are read as well, if
	// they are on the screen.
	if p := d.m.top(); p != nil {
		var words []string
		for _, line := range p.draw(d.m, min(p.width(), d.m.w-2)-6) {
			if line = strings.TrimSpace(unstyled(line)); strings.Contains(got, line) {
				words = append(words, strings.Fields(line)...)
			}
		}
		panes[-1] = words
	}
	for _, words := range panes {
		flat += "\n" + strings.Join(words, " ")
	}
	for _, w := range want {
		if !strings.Contains(got, w) && !strings.Contains(flat, w) {
			d.t.Fatalf("%q is not on the screen:\n%s", w, got)
		}
	}
}

func (d *driver) hides(words ...string) {
	d.t.Helper()
	for _, w := range words {
		if got := d.text(); strings.Contains(got, w) {
			d.t.Fatalf("%q is on the screen:\n%s", w, got)
		}
	}
}

// mode checks which mode the header says is on. Where all of them show, it is the
// one with the thick line under it.
func (d *driver) mode(want string) {
	d.t.Helper()
	rows := strings.Split(d.text(), "\n")
	before, _, found := strings.Cut(rows[0], want)
	if !found {
		d.t.Fatalf("%q is not in the header:\n%s", want, rows[0])
	}
	under := ansi.Cut(rows[1], cellWidth(before), cellWidth(before)+cellWidth(want))
	others := 0
	for _, other := range []string{"PLAN", "LEARN", "AUTO"} {
		if strings.Contains(rows[0], other) {
			others++
		}
	}
	if others > 1 && under != strings.Repeat("━", cellWidth(want)) {
		d.t.Fatalf("%q is not the mode that is on:\n%s\n%s", want, rows[0], rows[1])
	}
}

var sizes = []struct {
	name string
	w, h int
}{{"wide", 160, 45}, {"medium", 100, 30}, {"small", 60, 20}}

// picture compares the screen with the saved one, at every size.
func (d *driver) picture(name string) {
	d.t.Helper()
	for _, s := range sizes {
		d.size(s.w, s.h)
		got := d.text()
		for i, line := range strings.Split(d.m.draw(), "\n") {
			if n := cellWidth(line); n != s.w {
				d.t.Errorf("%s %s: line %d is %d cells wide", name, s.name, i+1, n)
			}
		}
		if n := strings.Count(got, "\n"); n != s.h {
			d.t.Errorf("%s %s: %d lines", name, s.name, n)
		}
		file := filepath.Join("testdata", name+"-"+s.name+".txt")
		if *update {
			if err := os.MkdirAll("testdata", 0o755); err != nil {
				d.t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				d.t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(file)
		if err != nil {
			d.t.Fatal(err)
		}
		if got != string(want) {
			d.t.Errorf("%s has changed. Look at it, then run go test ./internal/ui -update\n%s", file, got)
		}
	}
	d.size(160, 45)
}
