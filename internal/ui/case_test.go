package ui

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

func (d *driver) importFile(text string) {
	d.t.Helper()
	file := filepath.Join(d.t.TempDir(), "monday scan.xml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		d.t.Fatal(err)
	}
	d.press("i")
	d.sees("Which scan do you want to import?")
	d.send(tea.PasteMsg{Content: strings.ReplaceAll(file, " ", `\ `)}) // as a terminal does when a file is dropped
	d.press("enter")
}

func TestImportAndEvidence(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.press("i")
		d.answer("/nowhere/scan.xml")
		d.sees("Which scan do you want to import?", "There is no file there")
		d.press("esc")
		scan := apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Apache Tomcat")
		d.importFile(scan)
		d.sees("This looks like an nmap scan. Import it?", "Nothing is added until you say so.", "Hosts: 1. Open ports: 2, of which 2 are new.")
		d.picture("import")
		if n := len(d.m.work.snap.Evidence); n != 0 {
			t.Fatal("it was added without a yes")
		}
		d.press("y")
		d.sees("E-001 Imported scan", "8080/tcp", "Original saved and unchanged")
		d.picture("evidence")

		// Find in the text, then switch to the original.
		d.press("/")
		d.write("tomcat")
		d.press("enter")
		d.sees("match 1 of 1")
		d.press("esc", "tab")
		d.sees("<?xml", "Only the layout was changed")
		d.press("tab")
		d.sees("<?xml", "Original saved and unchanged")
		d.press("tab")
		d.sees("Word for word what the AI gets")
		d.press("tab")

		// A finding from a marked line is about that port.
		d.press("end", "f")
		d.sees("What’s the problem?", "About 10.0.0.5:8080")
		d.answer("Old Tomcat")

		// Leaving keeps it, and f brings it back.
		d.exit()
		d.launch("")
		d.press("enter", "f")
		d.sees("You started a finding: Old Tomcat")
		d.press("enter")
		d.sees("What did you see?")
		d.press("esc")
		d.sees("Old Tomcat")
		d.press("esc")

		d.importFile(scan)
		d.sees("This file is already here as E-001. Nothing changed.")
	})
}

func TestSearch(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.press("ctrl+k")
		d.sees("New workspace", "Theme Rose")
		d.press("esc")
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Apache Tomcat"))
		d.press("y", "ctrl+k")
		d.write("tomcat")
		d.sees("8080/tcp http Apache Tomcat", "10.0.0.5", "in the evidence")
		d.picture("search")
		d.press("enter")
		d.sees("› 8080/tcp")
		d.press("ctrl+k")
		d.write("zzz")
		d.sees("Nothing matches")
		d.press("esc", "ctrl+k")
		d.write("theme green")
		d.press("enter")
		if d.m.look.Name != "Green" {
			d.t.Fatal(d.m.look.Name)
		}
		d.exit()
		d.launch("")
		if d.m.look.Name != "Green" {
			d.t.Fatal("the theme was not kept")
		}
	})
}

func TestExplain(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.press("n")
		d.write("a?b")
		d.sees("a?b") // a letter while typing, not a key
		d.press("esc")
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "8080 http Apache Tomcat"))
		d.press("y")
		d.choose("10.0.0.5")
		d.press("tab", "down", "?")
		d.sees("A port is a numbered door into a computer.", "Apache Tomcat is answering", "Why it matters", "Next step")
		d.picture("explain")
		d.press("?")
		d.sees("Keys", "run an action on the selection")
		d.press("esc")
		for _, name := range []string{"10.0.0.0/24", "app.acme.test", "10.0.0.10", "Findings", "Evidence", "Scope", "Jobs"} {
			d.choose(name)
			d.press("?")
			if e, ok := d.m.top().(*explanation); !ok || e.title == "" || e.text == "" || e.next == "" {
				d.t.Errorf("%s: %+v", name, e)
			}
			d.press("esc")
		}
	})
}

// When the scope gets smaller, what it no longer allows stops.
func TestSmallerScopeStopsScans(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		defer d.world.Hold()()
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		d.answer("nmap -sV 10.0.0.5")
		d.press("enter")
		if d.m.work.ws.Busy() != 1 {
			t.Fatalf("it does not run:\n%s", d.text())
		}
		d.choose("Scope")
		d.press("enter", "n")
		d.answer("!10.0.0.5")
		d.sees("1 action was stopped, because the scope got smaller.")
		if d.m.work.ws.Busy() != 0 {
			t.Fatal("it still runs")
		}
	})
}

func TestPasswordsGoToTheKeychain(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		d.answer("curl -u " + strings.Join([]string{"admin", "made-up-pass"}, ":") + " http://10.0.0.5/")
		d.press("enter")
		d.sees("This command has a password in it.")
		d.answer("web")
		d.sees("{{cred:web}}")
		d.hides("made-up-pass")
		if n := len(d.world.Started()); n != 0 {
			t.Fatal("it ran before the new command was shown")
		}
		d.press("enter")
		if n := len(d.world.Started()); n != 1 {
			t.Fatalf("%d ran:\n%s", n, d.text())
		}
		for _, j := range d.m.work.snap.Jobs {
			if strings.Contains(j.Command, "made-up") {
				t.Errorf("the log holds the password: %s", j.Command)
			}
		}
	})
}

func TestWhenTheRunnerCannotStart(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Failing = errors.New("sudo was cancelled")
		d.create()
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		d.answer("nmap -sV 10.0.0.5")
		d.press("enter")
		d.sees("Nothing was run.", "udo was cancelled")
		if n := len(d.m.work.snap.Jobs); n != 0 {
			t.Errorf("%d jobs", n)
		}
	})
}

// What a tool prints may hold codes that move the cursor or change colours.
func TestHostileOutputCannotDraw(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.world.Answer("nmap", "\x1b[2J\x1b[H\x1b]0;owned\x07fine \u202etxt.exe\u202c\r\nnext\x9b31mred")
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		d.answer("nmap -sV 10.0.0.5")
		d.press("enter")
		d.choose("Evidence")
		d.press("enter", "enter")
		d.sees("fine", "next")
		for _, bad := range []string{"\x1b[2J", "\x1b[H", "\x1b]0", "\x07", "\u202e", "\x9b"} {
			if strings.Contains(d.m.draw(), bad) {
				t.Errorf("%q reaches the terminal", bad)
			}
		}
	})
}

func TestArchive(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.exit()
		d.launch("")
		d.press("a")
		d.sees("No workspaces yet", "acme-external is archived.")
		d.press("v")
		d.sees("Archived workspaces", "acme-external")
		d.press("a", "v")
		d.sees("acme-external")
		d.press("n")
		d.answer("half-done")
		d.exit()
		d.launch("")
		d.sees("half-done", "Finish setting up")
		d.press("a")
		d.sees("Delete the answers for half-done?")
		d.press("y")
		d.hides("half-done")
	})
}

// A question may appear while somebody types. It must not take that key.
func TestQuestionsIgnoreEarlyKeys(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		done := false
		d.m.ask(question{title: "Sure?", then: func(*Model) tea.Cmd { done = true; return nil }})
		d.send(tea.KeyPressMsg{Code: 'y', Text: "y"})
		if done || d.m.top() == nil {
			t.Fatal("it took a key right away")
		}
		d.press("y")
		if !done {
			t.Fatal("it ignores keys later too")
		}
	})
}

func TestTooSmall(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		for _, s := range [][2]int{{59, 30}, {80, 19}, {10, 3}, {1, 1}} {
			d.size(s[0], s[1])
			if s[0] > 20 {
				d.sees("at least 60 by 20")
			}
		}
	})
}

// The screens know only package app, so nothing can go around its checks.
func TestImports(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			p := strings.Trim(i.Path.Value, `"`)
			if strings.HasPrefix(p, "github.com/xkaper001/rogue/") && !strings.HasPrefix(p, "github.com/xkaper001/rogue/internal/app") || p == "os/exec" || p == "database/sql" {
				t.Errorf("%s imports %s", name, p)
			}
		}
	}
}

// A name led to an address nobody confirmed. It waits until the operator says
// whether the permission covers it.
func TestReviewAnAddress(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.world.Answer("dig", "app.acme.test. 60 IN A 203.0.113.9\n")
		d.world.Name("app.acme.test", "203.0.113.9")
		d.choose("app.acme.test")
		d.press("r", "y")
		d.sees("DNS lookup")
		d.press("enter")
		if d.m.top() != nil { // Rogue asks, because the address is new
			d.press("y")
		}
		d.choose("Scope")
		d.press("enter", "end")
		d.sees("203.0.113.9", "◌ needs review", "Is this included in your permission?")
		d.picture("scope-review")
		d.press("l")
		d.sees("It stays here until you decide.")
		d.press("y")
		d.sees("203.0.113.9 is allowed.")
		if n := len(d.m.work.snap.Scope.Pending); n != 0 {
			t.Errorf("%d still wait", n)
		}
	})
}

func TestChangedEvidenceNeedsReviewAgain(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.press("y", "end", "f")
		d.answer("Old SSH")
		d.press("enter", "enter", "enter", "ctrl+s")
		d.press("enter", "y")
		d.sees("F-001 is confirmed.")
		d.press("]") // fixed needs a newer check
		d.sees("Fixed needs evidence from a new check.")
		d.importFileFrom("Evidence", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx"))
		d.choose("Findings")
		d.press("enter", "e")
		d.sees("Ready to save")
		d.press("up", "up", "up", "down", "down", "down", "enter")
		d.sees("What shows it?")
		d.press("up", "up", "space", "enter", "ctrl+s")
		if f := d.m.work.snap.Findings[0]; f.State != 0 || len(f.Evidence) != 2 {
			t.Fatalf("%+v\n%s", f, d.text())
		}
		d.press("]", "y", "x")
		d.sees("Discard F-001?")
		d.press("y")
		d.sees("No findings yet")
		d.press("tab")
		d.sees("F-001", "Old SSH")
	})
}

func (d *driver) importFileFrom(screen, text string) {
	d.choose(screen)
	d.importFile(text)
	d.press("y")
}
