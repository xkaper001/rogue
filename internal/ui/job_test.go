package ui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// create answers the questions of a new workspace on a practice network.
func (d *driver) create() {
	d.t.Helper()
	d.press("n")
	d.answer("acme-external")
	d.answer("Check the public systems")
	d.press("enter") // my own lab
	d.press("enter") // no limits
	d.sees("What may you test?")
	d.answer("10.0.0.0/24")
	d.answer("app.acme.test")
	d.press("enter") // only the website
	d.press("enter") // nothing more
	d.sees("Is anything off limits?")
	d.answer("10.0.0.10")
	d.sees("Does 10.0.0.10 have other addresses?")
	d.press("enter")
	d.sees("Does this work need a VPN?")
	d.press("enter")
	d.sees("Ready to create")
	d.press("ctrl+s")
	d.sees("app.acme.test", "10.0.0.0/24", "10.0.0.10", "excluded")
}

// choose moves down the list on the left to a line.
func (d *driver) choose(name string) {
	d.t.Helper()
	d.press("esc")
	d.m.screen = d.m.work
	d.press("up", "up", "up", "up", "up", "up", "up", "up", "up", "up", "up")
	for range 20 {
		if strings.TrimPrefix(d.m.work.left, "target ") == name {
			return
		}
		d.press("down")
	}
	d.t.Fatalf("%s is not in the list:\n%s", name, d.text())
}

// The whole of phase 3: from an empty Home to a confirmed finding.
func TestFromEmptyHomeToConfirmedFinding(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.sees("No workspaces yet")
		d.picture("home-empty")
		d.create()
		if got := append(d.world.Started(), d.world.Lookups()...); len(got) != 0 {
			d.t.Fatalf("creating a workspace contacted something: %q", got)
		}
		d.picture("main-new")

		// Find the hosts, then look at one.
		d.world.Answer("-sn", `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host><runstats><finished time="2"/></runstats></nmaprun>`)
		d.world.Answer("-sV", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx", "8080 http Apache Tomcat"))
		d.choose("10.0.0.0/24")
		d.press("r")
		d.sees("Run tools in this workspace without the gateway?")
		d.picture("gateway")
		d.press("y")
		d.sees("Run on 10.0.0.0/24", "Blocked:", "10.0.0.10 is excluded", "RUN THIS INSTEAD", "Nothing was sent.")
		d.picture("run-instead")
		d.press("enter")
		if len(d.world.Started()) != 0 {
			d.t.Fatal("it ran without being shown first")
		}
		d.sees("--exclude 10.0.0.10", "in scope", "not enforced")
		d.hides("Blocked:")
		d.picture("run")
		d.press("enter")
		if len(d.world.Started()) != 1 {
			d.t.Fatalf("nothing ran:\n%s", d.text())
		}
		d.choose("10.0.0.5")
		d.press("r")
		d.sees("Run on 10.0.0.5", "Service scan")
		d.press("enter")
		d.sees("22/tcp", "80/tcp", "8080/tcp", "Apache Tomcat")
		d.press("tab", "down", "down")
		d.picture("main")

		// Write a finding about the chosen port.
		d.press("f")
		d.sees("What’s the problem?", "About 10.0.0.5:8080")
		d.answer("Admin page can be reached")
		d.answer("The admin page opens from outside.")
		d.press("up", "enter")
		d.sees("What shows it?", "[x] E-002")
		d.picture("finding-evidence")
		d.press("enter")
		d.sees("Ready to save")
		d.picture("finding-review")
		d.press("ctrl+s")
		d.sees("needs review", "F-001", "Does the evidence support this?")
		d.picture("findings")
		d.press("enter")
		d.sees("Does the evidence support this?", "Yes, confirm it")
		d.press("y")
		if f := d.m.work.snap.Findings[0]; f.State != 1 || f.Severity != "high" {
			d.t.Fatalf("%+v", f)
		}
		d.sees("F-001 is confirmed.")

		// It is all still there the next time.
		d.exit()
		d.launch("")
		d.sees("acme-external")
		d.picture("home")
		d.press("enter")
		d.choose("10.0.0.5")
		d.press("tab", "down", "down")
		d.sees("Apache Tomcat", "F-001 Admin page can be reached")
	})
}

// Closing at any question loses nothing, and a draft contacts nobody.
func TestClosingAtEveryQuestion(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		again := func(title string) {
			t.Helper()
			d.sees(title)
			before := d.m.screen.(*form).at
			d.exit()
			d.launch("")
			d.sees("Finish setting up")
			d.press("enter")
			d.sees(title)
			if after := d.m.screen.(*form).at; after != before {
				t.Fatalf("left at %s and came back at %s", before, after)
			}
		}
		d.press("n")
		d.answer("acme-external")
		again("What do you want to find out?")
		d.picture("new-goal")
		d.answer("Check the public systems")
		again("Who said you can test this?")
		d.picture("new-permission")
		d.press("down", "down", "enter")
		again("What’s the client’s reference?")
		d.answer("ACME-114")
		again("When may you test?")
		d.press("down", "enter")
		again("What’s the last day of testing?")
		d.answer("yesterday")
		d.sees("yesterday") // the mistake stays in the field
		d.exit()
		d.launch("")
		d.press("enter")
		d.answer("2030-01-15")
		d.press("down", "down", "enter")
		again("At which hours may you test?")
		d.answer("22:00-06:00")
		d.sees("2030-01-15", "22:00")
		d.press("enter")
		again("What may you test?")
		d.answer("10.0.0.0/24")
		d.answer("app.acme.test")
		again("What may you test at app.acme.test?")
		d.picture("new-covers")
		d.press("down", "enter")
		again("What may you test?")
		d.sees("10.0.0.0/24", "256 addresses", "whole server")
		d.picture("new-targets")
		d.press("enter")
		again("Is anything off limits?")
		d.answer("10.0.0.10")
		again("Does 10.0.0.10 have other addresses?")
		d.press("enter")
		again("Does this work need a VPN?")
		d.picture("new-vpn")
		d.press("enter")
		again("Ready to create")
		d.sees("acme-external", "Check the public systems", "A client asked me to, ACME-114", "2030-01-15, 22:00-06:00", "2 added", "1 added", "Nothing is contacted yet.")
		d.picture("new-review")

		// Choosing a line goes to that question and straight back.
		d.press("enter")
		d.sees("What should we call this?", "acme-external")
		d.write("-2")
		d.press("enter")
		d.sees("Ready to create", "acme-external-2")
		if got := append(d.world.Started(), d.world.Lookups()...); len(got) != 0 {
			t.Fatalf("a draft contacted something: %q", got)
		}
		d.press("ctrl+s")
		d.sees("TARGETS", "10.0.0.0/24")
		d.exit()
		d.launch("")
		d.hides("Finish setting up")
	})
}

func TestEscapeKeepsWhatWasTyped(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.press("n")
		d.answer("acme")
		d.write("half a sente")
		d.press("esc")
		d.sees("What should we call this?")
		d.press("enter")
		d.sees("half a sente")
	})
}

func TestStoppingAndQuittingAskFirst(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		release := d.world.Hold()
		defer release()
		d.choose("10.0.0.0/24")
		d.press("r", "y", "enter", "enter")
		time.Sleep(3 * time.Second)
		d.settle()
		d.sees("x stop")
		d.picture("main-running")
		d.press("x")
		d.sees("Stop Find live hosts on 10.0.0.0/24?")
		d.press("enter") // no is the default
		if d.m.work.ws.Busy() != 1 {
			t.Fatal("it stopped without a yes")
		}
		d.press("ctrl+c")
		d.sees("1 action is still working. Stop and quit?")
		d.press("esc")
		if d.quit {
			t.Fatal("it quit without a yes")
		}
		d.press("x", "y")
		if d.m.work.ws.Busy() != 0 {
			t.Fatal("it is still running")
		}
		d.choose("Jobs")
		d.press("enter")
		d.picture("jobs")
	})
}

func TestScopeScreen(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.choose("Scope")
		d.press("enter")
		d.sees("Version 1", "10.0.0.10", "× excluded")
		d.press("n")
		d.answer("!10.0.0.7")
		d.sees("Version 2", "10.0.0.7 is excluded.")
		d.picture("scope")
		d.press("tab")
		d.sees("Version 1", "Version 2")
		d.picture("scope-history")
		d.press("tab", "d")
		d.sees("Remove 10.0.0.7 from the scope?")
		d.press("y")
		d.sees("Version 3")
		if n := len(d.m.work.snap.Scope.Entries); n != 3 {
			t.Fatalf("%d entries", n)
		}
	})
}

// An exclusion wins over the operator too, and nothing is sent.
func TestOwnCommand(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		d.answer("curl http://10.0.0.10/")
		d.sees("Blocked:", "Nothing was sent.")
		d.picture("blocked")
		d.press("enter", "enter")
		if got := d.world.Started(); len(got) != 0 {
			t.Fatalf("it ran %q", got)
		}
		d.press("esc")

		// Outside the scope: the host has to be typed.
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter")
		d.answer("curl http://192.0.2.7/")
		d.sees("192.0.2.7")
		d.press("enter")
		d.sees("Type 192.0.2.7 to run it once.")
		d.answer("yes")
		d.sees("That is not the same.")
		if got := d.world.Started(); len(got) != 0 {
			t.Fatalf("it ran %q", got)
		}
		d.press("esc", "esc")

		// Many passwords need their own yes.
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter")
		d.answer("hydra -l admin -P words.txt ssh://10.0.0.5")
		d.press("enter")
		for range 3 {
			if strings.Contains(d.text(), "This may lock accounts") {
				break
			}
			d.press("y")
		}
		d.sees("This may lock accounts. Does the client allow it?")
		d.picture("lock-warning")
		d.press("enter")
		if got := d.world.Started(); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "hydra") }) {
			t.Fatalf("it ran %q", got)
		}
	})
}
