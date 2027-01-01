package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// guarded is a workspace behind a gateway, with an AI.
func (d *driver) guarded() {
	d.t.Helper()
	d.world.Guard("10.0.0.10", "tcp", 1, 1000)
	d.world.App.Options.ProxyListen = apptest.Quiet // a real port has no place in a test with a made-up clock
	d.withAI()
}

// brief gives a goal and takes the brief as it is suggested.
func (d *driver) brief(goal string) {
	d.t.Helper()
	d.press("m", "down", "down", "enter")
	d.sees("What should it do?")
	d.answer(goal)
	d.sees("Ready to start")
}

func TestABriefFromQuestionsToResults(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.press("m")
		d.sees("It works alone, inside limits you set first")
		d.picture("modes")
		d.press("down", "down", "enter")
		d.sees("What should it do?", "Say what you want to know, in your own words.")
		d.picture("brief-goal")
		d.answer("Map all in-scope hosts")
		d.sees("Ready to start", "4 hours", "4 of 7", "50 a second per target", "10.0.0.10", "It works while Rogue is open", "rogue runner stop --all")
		d.picture("brief")
		d.size(60, 20)
		d.sees("Map all in-scope hosts", "4 hours", "Never touch", "› Start") // all of it, before it can start
		d.size(160, 45)

		// Each line can be changed, and comes back here.
		d.press("home", "down", "enter")
		d.sees("How long may it work?")
		d.picture("brief-time")
		d.press("down", "down", "enter")
		d.answer("90m")
		d.sees("Ready to start", "1h 30m")
		d.press("home", "down", "down", "enter")
		d.sees("How much may it spend on AI?")
		d.picture("brief-spend")
		d.press("enter")
		d.press("home", "down", "down", "down", "enter")
		d.sees("What may it do without asking?", "Password guessing: allowed if the agent finds it useful")
		d.picture("brief-allowed")

		// Password guessing needs its own yes, and a no switches it off.
		d.press("down", "down", "down", "down", "space", "enter")
		d.sees("This may lock accounts. Does the client allow it?")
		d.press("esc", "esc") // no answer is not a yes
		d.sees("Ready to start", "5 of 7")
		d.press("enter")
		d.sees("This may lock accounts. Does the client allow it?")
		d.press("enter")
		d.sees("Ready to start", "1h 30m", "4 of 7")
		d.press("home", "down", "down", "down", "down", "enter")
		d.sees("Rogue keeps to this in every job.")
		if d.m.work.snap.Mode != app.Plan || d.world.AI.Requests() != 0 {
			t.Fatal("something started before the operator said so")
		}

		release := d.world.Hold()
		d.world.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx"))
		d.world.AI.Does("next_step", nextScan).Does("shell", `{"command":"hydra -l root -P words.txt ssh://10.0.0.5","why":"weak logins"}`).Does("run_action", scan)
		d.press("end", "enter")
		d.soon()
		d.sees("Auto", "of 1h 30m", "Running now", "Service scan on 10.0.0.5", "Skipped for you to decide", "Anything outside the brief is skipped, never tried.", "pause", "stop everything", "take over")
		d.hides("Approve this step?", "Let the agent work alone now?")
		d.picture("auto")

		// The operator is away when it ends.
		d.world.AI.Does("propose_finding", `{"title":"SSH accepts passwords","summary":"The service offers password logins.","severity":"low","uncertain":"Nobody tried one","evidence":["E-002"],"host":"10.0.0.5","port":22}`).
			Does("finish_step", `{"state":"done","result":"SSH and a web server E-002"}`).Does("next_step", `{"what":"Try the logins","why":"SSH takes passwords"}`).Does("finish_step", `{"state":"skipped","reason":"not allowed"}`).Does("finish_goal", `{"summary":"Port 80 is new."}`)
		time.Sleep(80 * time.Minute)
		release()
		for range 5 { // the news arrives in parts
			d.soon()
		}
		time.Sleep(6 * time.Hour)
		d.press("down")
		d.sees("While you were away", "The agent finished its brief at", "1 finding to review", "1 low", "1 new service", "10.0.0.5:80", "1 skipped step for you to decide", "1 blocked connection")
		d.picture("away")
		d.press("down", "down", "enter")
		d.hides("While you were away")
		d.press("enter")
		d.sees("Run a command", "hydra")
		if d.reached("hydra") {
			t.Fatal("a skipped step ran")
		}

		// An answer that took long is not a job.
		d.press("esc", "esc")
		d.world.AI.Says("Port 80 is open.")
		d.press("a")
		d.write("What is open?")
		d.send(named["enter"])
		time.Sleep(2 * quiet)
		d.soon()
		d.sees("Port 80 is open.")
		d.hides("While you were away")
	})
}

func TestTakingOver(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.brief("Look at 10.0.0.5")
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
		d.press("enter")
		d.soon()
		d.press("p")
		d.soon()
		d.sees("Stands still: you paused it", "go on")
		d.hides("While you were away")
		d.world.AI.Does("run_action", strings.Replace(scan, "0.5", "0.6", 1))
		d.press("p")
		d.soon()
		d.press("t")
		d.sees("Take over?")
		d.press("y")
		d.soon()
		d.sees("Plan", "Stands still", "go on")
		d.world.AI.Does("finish_step", `{"state":"failed","reason":"stopped"}`).Does("next_step", nextScan).Does("run_action", strings.Replace(scan, "0.5", "0.7", 1))
		d.press("enter")
		d.soon()
		d.sees("Approve this step?")
		d.press("x", "y")
		d.soon()
		if d.m.work.agent.Busy {
			t.Error("it goes on")
		}
	})
}

func TestStoppingAndChangingTheBrief(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.brief("Look at 10.0.0.5")
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
		d.press("enter")
		d.soon()
		d.press("x")
		d.sees("Stop everything?")
		d.press("y")
		d.soon()
		if d.m.work.running() || d.m.work.agent.Busy {
			t.Fatal("something still runs")
		}

		// Another scope needs another look at the brief.
		d.press("tab")
		d.choose("Scope")
		d.press("enter", "n")
		d.answer("!10.0.0.20")
		d.press("esc")
		d.sees("the scope changed since", "Press b to")
		d.picture("alone-old-brief")
		d.press("p")
		d.sees("Change the brief", "The scope changed, so look at every line again.", "10.0.0.10, 10.0.0.20", "Save and go on")
		d.press("home", "down", "enter", "up", "enter")
		d.sees("Change the brief", "1 hour")
		d.world.AI.Says("I go on.").Says("I wait.")
		n := d.world.AI.Requests()
		d.press("enter")
		d.soon()
		if d.world.AI.Requests() == n {
			t.Error("it did not go on")
		}
		if b := d.m.work.goal(); b.Limits.Time != time.Hour || b.Brief.Revision != d.m.work.snap.Scope.Version {
			t.Errorf("%+v", b)
		}
	})
}

func TestResultsAreShownAfterOpeningAgain(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.brief("Look at 10.0.0.5")
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
		d.press("enter")
		d.soon()
		d.press("ctrl+c")
		d.sees("Stop and quit?")
		d.press("ctrl+c")
		close(d.done)
		d.launch("acme-external")
		d.sees("While you were away", "Rogue was closed")
		d.press("esc")
		d.hides("While you were away")
		d.sees("Overview", "Recent activity")
	})
}

func TestNoAutoWithoutTheGateway(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.press("m")
		d.sees("Not here: Rogue’s firewall is not on")
		d.press("down", "down", "enter")
		d.sees("Nothing works alone without Rogue’s firewall")
		if d.m.work.snap.Mode != app.Plan || strings.Contains(d.text(), "What should it do?") {
			t.Error("the brief opened")
		}
	})
}
