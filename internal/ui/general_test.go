package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// setting opens the page of a setting, with its line chosen.
func (d *driver) setting(name string) {
	d.t.Helper()
	d.press("ctrl+k")
	d.write(name)
	d.press("enter")
	d.sees("Settings", name)
}

func TestGeneralSettings(t *testing.T) {
	t.Setenv("VISUAL", "") // the page shows the editor of whoever runs this
	t.Setenv("EDITOR", "")
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.setting("Open to")
		d.sees("Home", "Direct", "ROGUE_WORKSPACES says so")
		t.Setenv("ROGUE_WORKSPACES", "/home/you/Rogue/Workspaces")
		d.press("esc")
		d.setting("Open to")
		d.picture("settings-general")
		d.press("down", "down", "enter")
		d.sees("Unset it to choose one here")
		d.later()
		t.Setenv("ROGUE_WORKSPACES", "")
		t.Setenv("HOME", t.TempDir())
		d.press("esc")
		d.setting("Workspaces folder")
		d.press("enter", "ctrl+u")
		d.answer("clients")
		d.sees("Give the whole path")
		d.press("ctrl+u")
		d.answer("~/Clients")
		d.sees("/Clients")
		if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), "Clients")); err != nil {
			t.Error(err)
		}
		if err := d.world.App.SetWorkspacesFolder("/"); err == nil && os.Getuid() != 0 {
			t.Error("a folder where nothing can be saved was taken")
		}
	})
}

// A long folder never pushes away the words that say what it is.
func TestLongChoices(t *testing.T) {
	l := newLook(Themes[0])
	folder := "/home/you/" + strings.Repeat("clients/", 20) + "acme"
	for _, w := range []int{40, 60, 80, 160} {
		row := unstyled(l.drawChoices([]choice{{label: "Workspaces folder", value: folder}}, 0, w, 9)[0])
		if !strings.Contains(row, "Workspaces folder  ") || !strings.Contains(row, "…") || !strings.Contains(row, "/acme") || cellWidth(row) > w {
			t.Errorf("%d: %q", w, row)
		}
	}
}

func TestStartingWhereYouLeft(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.setting("Open to")
		d.press("enter")
		d.sees("your last workspace")
		d.press("down", "enter")
		d.sees("New workspaces start in", "The ones you have keep their mode")
		d.press("down", "down", "enter") // from Direct to Autonomous
		d.sees("Nothing works alone without")
		d.press("enter", "down", "enter")
		if got := d.world.App.StartMode(); got != app.Assist {
			t.Error(got)
		}
		d.press("down", "down", "down", "down", "enter")
		d.sees("Which editor should open long text?")
		d.answer("no-such-editor-here")
		d.sees("There is no program")
		d.press("ctrl+u")
		d.answer("ls -l")
		d.later()
		d.sees("ls -l")
		d.exit()
		d.launch("")
		d.sees("acme-external", "Targets")
	})
}

func TestMouseAndHints(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.setting("Mouse")
		if d.m.View().MouseMode != tea.MouseModeCellMotion {
			t.Error("the mouse is off from the start")
		}
		d.press("enter")
		if d.m.View().MouseMode != tea.MouseModeNone {
			t.Error("the mouse is still on")
		}
		d.sees("esc close")
		d.press("down", "enter")
		d.hides("esc close")
		d.sees("Key hints along the bottom")
		d.press("esc")
		d.hides("^K search")
		d.picture("work-no-hints")
		d.press("m")
		d.sees("esc close") // a question still says how to answer it
		d.press("esc", "j")
		d.press("ctrl+k")
		d.write("nothing at all")
		d.sees("Nothing matches")
	})
}

func TestAppearance(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.setting("Movement")
		d.sees("Preview", "ROGUE_NO_ANIM switches it off for this start") // tests start like that
		d.picture("settings-appearance")
		d.press("down", "enter")
		d.sees("◉ ROGUE")
		d.hides("💀")
		d.press("down", "enter")
		d.sees("compact")
		d.picture("settings-appearance-compact")
		d.press("esc")
		d.picture("work-compact")
		rows := strings.Split(d.text(), "\n")
		if strings.Contains(rows[1], "──") || !strings.Contains(rows[len(rows)-2], "^K search") {
			t.Errorf("%q, %q", rows[1], rows[len(rows)-2])
		}
		d.press("m", "down", "enter")
		d.sees("mode now.")
		d.press("n", "n")
		d.size(60, 20)
		d.exit()
		d.launch("")
		d.hides("⣿", "💀")
		d.picture("home-plain")
	})
}

func TestMovementStops(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.m.opts.NoAnim = false
		if d.m.still() {
			t.Fatal("still from the start")
		}
		if err := d.world.App.SetPreferences(func(p *app.Preferences) { p.Still = true }); err != nil {
			t.Fatal(err)
		}
		d.run(d.m.loadPrefs(nothing))
		d.settle()
		before := d.m.spinner()
		for range 3 {
			d.m.Update(tick{})
		}
		if !d.m.still() || d.m.spinner() != before {
			t.Error("it still moves")
		}
	})
}

func TestTheUsualLimits(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.press("s")
		d.setting("Longest run")
		d.sees("4 hours", "$5.00", "after 30 minutes")
		d.press("w")
		d.sees("Open a workspace first")
		d.press("enter", "down", "enter")
		d.sees("8 hours")
		d.press("down", "enter", "down", "down", "enter")
		d.sees("How much may a job spend on AI?")
		d.answer("0")
		d.sees("more than zero")
		d.press("ctrl+u")
		d.answer("7.50")
		d.sees("$7.50")
		d.press("esc", "esc")

		d.guarded()
		d.setting("Longest run")
		d.press("w")
		d.sees("Longest run in acme-external")
		d.press("up", "up", "enter")
		d.sees("Only in acme-external", "1 hour", "8 hours")
		d.later()
		d.picture("settings-away-here")
		d.press("esc")
		d.press("m", "down", "down", "enter")
		d.answer("Look at 10.0.0.5")
		d.sees("How long may it work?")
		d.sees("› 1 hour")
		d.press("esc", "esc", "esc")
		d.setting("Longest run")
		d.press("w", "down", "down", "down", "down", "enter")
		d.hides("Only in acme-external")
	})
}
