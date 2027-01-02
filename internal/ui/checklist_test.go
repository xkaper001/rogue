package ui

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

func TestChecklist(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.choose("Checklist")
		d.sees("What to check on each target")
		d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Tomcat"))
		d.press("y", "esc")
		d.choose("10.0.0.5")
		d.press("ctrl+k")
		d.write("checklist")
		d.press("enter")
		d.sees("10.0.0.5 2 of 13 done", "First scan saved", "E-001", "All ports covered", "not yet", "The case proves it: E-001.")
		d.press("space")
		d.sees("Rogue ticked this from E-001.")
		d.press("down", "down", "down", "down", "down")
		d.sees("STILL TO DO", "22/tcp OpenSSH", "8080/tcp Tomcat", "Rogue ticks this when each open port has its own evidence.", "go to 22")

		// A person says why.
		d.press("end", "up", "space")
		d.sees("How did you check this?")
		d.press("enter")
		d.sees("Say why. Without a reason nobody can follow it later.")
		d.answer("Nothing was created")
		d.sees("3 of 13 done", "you: Nothing was created", "TICKED BY YOU", "take it back")
		d.press("up", "up", "s")
		d.sees("Why do you skip this?")
		d.answer("Not allowed by the client")
		d.sees("– Password testing", "SKIPPED BY YOU", "Only you can tick this. No saved fact can prove it.")
		d.picture("checklist")
		d.press("s")
		d.sees("Taken back.", "○ Password testing")

		d.press("tab")
		d.sees("Access control tested", "Address looked up")
		d.press("t")
		d.sees("Checklist of which target?", "app.acme.test")
		d.hides("› 10.0.0.10")
		d.press("esc", "tab", "?")
		d.sees("WHY IT MATTERS")
		d.press("esc", "enter")
		if got := append(d.world.Started(), d.world.Lookups()...); len(got) != 0 {
			d.t.Fatalf("the checklist started something: %q", got)
		}
		d.choose("Checklist")
		d.press("enter", "down", "down", "down", "down", "down", "enter")
		d.sees("› 22/tcp")
	})
}

func TestChecklistInASmallWindow(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.choose("Checklist")
		d.press("enter")
		d.picture("checklist-web")
		d.size(60, 20)
		d.press("down", "enter")
		d.sees("The first page shows what the app is")
		d.picture("checklist-item")
		d.size(60, 20)
		d.press("esc", "s")
		d.sees("Why do you skip this?")
	})
}
