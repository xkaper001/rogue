package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// found makes a workspace with two findings that nobody confirmed.
func (d *driver) found() {
	d.t.Helper()
	d.create()
	d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Tomcat"))
	d.press("y")
	for _, title := range []string{"Tomcat out of date", "Weak SSH settings"} {
		d.press("esc")
		d.choose("10.0.0.5")
		d.press("enter", "end", "f")
		d.answer(title)
		d.answer("Seen in the scan")
		d.press("enter", "enter", "ctrl+s")
	}
	d.press("esc")
}

func TestReport(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.found()
		d.choose("Report")
		d.sees("What the client gets")
		d.press("enter")
		d.sees("Not started", "Summary", "empty", "None yet.", "2 items are left out", "F-001 and F-002 still need review", "3 sections are empty")
		d.picture("report-empty")

		// Writing, with characters that are commands elsewhere.
		d.press("enter")
		d.write("We tested one system. No serious problems: h, l, p and v.")
		d.sees("Draft", "Kept as you type")
		d.send(tea.PasteMsg{Content: "\nPasted \x1b[31mred\u202e text"})
		d.sees("Pasted red text")
		time.Sleep(2 * time.Second)
		d.settle()
		d.sees("Draft kept")
		d.picture("report-writing")
		d.press("esc", "n")
		d.answer("Security test of Acme's public systems")
		d.sees("Who is it for?")
		d.answer("Acme")
		d.sees("Security test of Acme's public systems", "Prepared for Acme, ")

		d.press("ctrl+s")
		d.sees("Saved version 1.", "Version 1 saved just now")
		d.press("ctrl+s")
		d.sees("Nothing changed since version 1.")
		d.press("down")
		d.sees("Who gave permission, the dates and the scope are added for you.", "must not be touched")
		d.press("down")
		d.sees("No finding was confirmed.", "Left out, because nobody has confirmed them yet: F-001 and F-002.")
		d.press("down", "down", "enter")
		d.sees("The list of evidence fills itself in.")

		d.press("esc")
		d.choose("Findings")
		d.press("enter", "enter", "y")
		d.sees("F-002 is confirmed.")
		d.press("esc")
		d.choose("Report")
		d.press("enter")
		d.sees("Findings changed since version 1", "F-002 new", "1 item is left out")
		d.press("up", "up")
		d.sees("Weak SSH settings", "medium", "open")
		d.hides("Tomcat out of date")
		d.picture("report")
		d.press("p")
		d.sees("Prepared for Acme", "Scope and method")
		d.picture("report-preview")
		d.press("end")
		d.sees("latest hash on")
		d.press("v")
		d.sees("Version 1", "by you", "Findings since then: F-002 new.")
		d.picture("report-versions")
		d.press("esc", "tab")
		d.size(60, 20)
		d.sees("Before you send it")
		d.size(160, 45)
	})
}

func TestReportSurvivesACrash(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.found()
		d.choose("Report")
		d.press("enter", "enter")
		d.write("Half a sentence")
		d.exit()
		d.launch("acme-external")
		d.choose("Report")
		d.press("enter")
		d.sees("Half a sentence", "Draft kept")

		// An older version comes back only after a question.
		d.press("ctrl+s", "enter")
		d.write(" and more")
		d.press("esc", "v", "u")
		d.sees("Replace what you are writing with version 1?")
		d.press("esc")
		d.press("u", "y")
		d.sees("This is version 1 now.")
		d.hides("and more")
	})
}

func TestReportInAnEditor(t *testing.T) {
	file := filepath.Join(t.TempDir(), "editor")
	if err := os.WriteFile(file, []byte("#!/bin/sh\nprintf ', then\\033 changed' >> \"$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", file)
	drive(t, func(_ *testing.T, d *driver) {
		d.found()
		d.choose("Report")
		d.press("enter", "enter")
		d.write("Typed here")
		d.press("ctrl+o")
		d.sees("Typed here, then changed", "Hidden characters were taken out", "Draft kept")
	})
}

func TestPathGoesInTheReport(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.network()
		d.choose("Graph")
		d.press("enter", "end", "tab", "+")
		d.sees("Added to the report.")
		d.press("+")
		d.sees("This path is in the report already")
		d.press("esc")
		d.choose("Report")
		d.press("enter", "down", "down")
		d.sees("How it is connected", "is an address of")
		d.press("x")
		d.sees("Which path do you want to take out?")
		d.press("enter")
		d.sees("Taken out.")
		d.press("x")
		d.sees("No path is in the report.")
	})
}

func TestTheAgentDraftsTheReport(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.withAI()
		d.press("ctrl+k")
		d.write("report")
		d.sees("› Report")
		d.press("enter")
		d.sees("Before you send it")
		d.press("n")
		d.answer("My title")
		d.answer("Acme")
		d.press("enter")
		d.write("My own words")
		d.press("esc")
		d.world.AI.Does("write_report_draft", `{"summary":"Its \u003cb\u003ewords","method":"It looked at two ports."}`)
		d.press("a")
		d.soon()
		d.sees("The agent wrote version 1.", "My own words", "Version 1, agent’s")
		if s := d.world.AI.Sent(); len(s) == 0 {
			d.t.Fatal("nothing was asked")
		}
		d.press("v")
		d.sees("by the agent", "The agent wrote this. It is not exported until you go on from it and save it as yours.", "Its <b>words")
		d.picture("report-draft")
		d.press("u")
		d.sees("Replace what you are writing with version 1?")
		d.press("y")
		d.sees("My title", "Prepared for Acme", "Its <b>words", "Draft")
		d.hides("My own words")
	})
}

func TestExportTheReport(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.found()
		d.choose("Findings")
		d.press("enter", "enter", "y", "esc")
		d.choose("Report")
		d.press("enter", "enter")
		d.write("One problem. pass" + "word: hunter2")
		d.press("esc")
		d.sees("Export as", "(•) PDF", "( ) Web page", "( ) Markdown", "( ) Everything, as a zip", "Privacy", "[x] Hide passwords and keys", "[ ] Replace names with aliases", "^E  Export")
		d.press("ctrl+e")
		d.sees("Save this as a version and export it?")
		d.press("esc")
		d.hides("Exported")
		d.press("ctrl+e", "y")
		d.sees("✓ Exported", "acme-external-report.pdf", "SHA-256", "Passwords and keys are hidden where Rogue recognised them.", "Left out: F-001, because nobody has confirmed it yet.")
		d.press("enter")

		// Another format, with the choices on the right.
		d.press("tab", "down", "down", "space")
		d.sees("(•) Markdown")
		d.press("down", "down", "down", "enter")
		d.sees("[x] Replace names with aliases", "Aliases are not a guarantee")
		d.picture("report-export")
		d.press("ctrl+e")
		d.sees("acme-external-report.md", "Names of machines and domains are replaced")
		d.press("enter")

		// Without hiding there is a warning, and a second question.
		d.press("up", "enter")
		d.sees("[ ] Hide passwords and keys", "Every password and key will be readable.", "^E asks once more.")
		d.press("ctrl+e")
		d.sees("Export with every password and key in it?", "The log keeps that you chose this.")
		d.picture("report-export-secrets")
		d.press("n")
		d.hides("✓ Exported")
		d.press("ctrl+e", "y")
		d.sees("acme-external-report-2.md", "Passwords and keys are NOT hidden.")
		d.press("enter")
		d.sees("[x] Hide passwords and keys")

		dir := filepath.Join(d.m.work.ws.Folder(), "exports")
		for name, want := range map[string]bool{"acme-external-report.md": false, "acme-external-report-2.md": true} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(b), "hunter2"); got != want {
				t.Errorf("%s holds the password: %v", name, got)
			}
		}
		d.press("esc", "esc")
		d.choose("Timeline")
		d.press("enter")
		d.sees("Exported the report as a PDF as acme-external-report.pdf", "WITH passwords and keys")
	})
}
