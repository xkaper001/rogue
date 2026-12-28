package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// someFiles fills a home folder with made-up names.
func someFiles(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, name := range []string{"Downloads/.part", "Downloads/monday-scan.xml", "Downloads/monday-notes.txt", "Downloads/sc\x1b[2Jan", "Downloads/tuesday 1", "Downloads/tuesday 2",
		"Downloads/tuesday 3", "Downloads/wednesday", "Documents/a", "list.txt"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, name), []byte("admin\nlogin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestAPathIsSuggestedAndCompleted(t *testing.T) {
	home := someFiles(t)
	if err := os.WriteFile(filepath.Join(home, "Downloads/monday-scan.xml"), []byte(apptest.NmapXML("10.0.0.5", "80 http nginx")), 0o600); err != nil {
		t.Fatal(err)
	}
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.press("i")
		d.sees("Which scan do you want to import?", "tab complete")
		d.write("~/Do")
		d.sees("Documents/", "Downloads/")
		d.hides("list.txt")
		d.write("w")
		d.press("tab")
		d.sees("~/Downloads/", "monday-scan.xml", `sc\u001b[2Jan`, "and 3 more")
		d.hides(".part")
		d.picture("import-path")
		d.write(".")
		d.sees(".part")
		d.press("ctrl+u")
		d.hides(".part")
		d.write("~/Downloads/mon")
		d.press("tab")
		d.sees("~/Downloads/monday-")
		d.write("s")
		d.press("tab", "enter")
		d.sees("This looks like an nmap scan. Import it?")
	})
}

// Tab waits for the answer, and an answer about older text is dropped.
func TestALatePathAnswer(t *testing.T) {
	someFiles(t)
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.press("i")
		p := d.m.top().(*prompt)
		p.field.set("~/Dow")
		first := d.m.suggest(p.field)
		p.field.set("~/li") // typed while the folder is read
		if again := d.m.suggest(p.field); first == nil || again != nil {
			t.Fatal("two folders are read at once")
		}
		if cmd := d.m.complete(p.field); cmd != nil || p.field.value() != "~/li" {
			t.Fatal("tab did not wait")
		}
		d.hides("Downloads/")
		d.run(first)
		d.settle()
		if got := p.field.value(); got != "~/list.txt" {
			t.Errorf("tab made it %q", got)
		}
		d.hides("Downloads/")
	})
}

func TestPathsInOtherPlaces(t *testing.T) {
	someFiles(t)
	drive(t, func(t *testing.T, d *driver) {
		d.press("o")
		d.write("~/D")
		d.sees("Documents/", "Downloads/")
		d.press("ctrl+u")
		d.write("~/l")
		d.hides("list.txt") // it is no folder
		d.press("esc")
		d.create()
		d.setting("Workspaces folder")
		t.Setenv("ROGUE_WORKSPACES", "")
		d.press("esc")
		d.setting("Workspaces folder")
		d.press("enter", "ctrl+u")
		d.write("~/Doc")
		d.press("tab")
		d.sees("~/Documents/")
		d.press("esc")
		d.setting("Editor for long text")
		d.press("enter", "ctrl+u")
		d.write("nano -T ~/Doc")
		d.press("tab")
		d.sees("nano -T ~/Documents/")
		d.press("esc")
	})
}

func TestDroppingAFileStillWorks(t *testing.T) {
	home := someFiles(t)
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.press("i")
		d.send(tea.PasteMsg{Content: strings.ReplaceAll(home, " ", `\ `) + `/Downloads/tuesday\ 1`})
		d.sees("tuesday 1")
		d.press("enter")
		d.hides("There is no file there")
	})
}
