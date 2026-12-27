package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// guarded is a workspace behind a gateway, with an AI.
func (d *driver) guarded() {
	d.t.Helper()
	d.world.Guard("10.0.0.10", "tcp", 1, 1000)
	d.world.App.Options.ProxyListen = apptest.Quiet // a real port has no place in a test with a made-up clock
	d.withAI()
}

// brief answers every question of a brief as it is suggested.
func (d *driver) brief(goal string) {
	d.t.Helper()
	d.press("m", "down", "down", "enter")
	d.sees("What should it do?")
	d.answer(goal)
	d.press("enter", "enter", "enter")
	d.sees("Ready to start")
}

const alonePlan = `{"steps":[{"what":"Scan the host","why":"see what runs"},{"what":"Try the logins"}]}`

func TestABriefFromQuestionsToResults(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.press("m")
		d.sees("The agent works alone, inside limits you set first")
		d.press("down", "down", "enter")
		d.sees("What should it do?", "Say what you want to know, in your own words.")
		d.picture("brief-goal")
		d.answer("Map all in-scope hosts")
		d.sees("How long may it work?")
		d.picture("brief-time")
		d.press("down", "down", "enter")
		d.answer("90m")
		d.sees("How much may it spend on AI?")
		d.picture("brief-spend")
		d.press("enter")
		d.sees("What may it do without asking?", "Password guessing: allowed if the agent finds it useful")
		d.picture("brief-allowed")

		// Password guessing needs its own yes, and a no switches it off.
		d.press("down", "down", "down", "down", "space", "enter")
		d.sees("This may lock accounts. Does the client allow it?")
		d.press("enter")
		d.sees("Ready to start", "1h 30m", "4 of 7", "50 a second per target", "10.0.0.10")
		d.picture("brief")
		d.press("down", "down", "down", "down", "enter")
		d.sees("Rogue keeps to this in every job.")
		if d.m.work.snap.Mode != "Direct" || d.world.AI.Requests() != 0 {
			t.Fatal("something started before the operator said so")
		}

		d.world.AI.Does("propose_plan", alonePlan)
		d.press("ctrl+s")
		d.soon()
		d.sees("Autonomous", "waiting for you", "Scan the host", "of 1h 30m", "Nothing has been sent yet.")
		d.picture("alone-plan")
		if d.reached("10.0.0.5") {
			t.Fatal("something ran before the plan was approved")
		}
		d.press("ctrl+s")
		d.sees("Let the agent work alone now?", "It works only while Rogue is open", "rogue runner stop --all")
		d.picture("alone-start")

		release := d.world.Hold()
		d.world.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx"))
		d.world.AI.Does("start_step", `{"number":1}`).Does("shell", `{"command":"hydra -l root -P words.txt ssh://10.0.0.5","why":"weak logins"}`).Does("run_action", scan)
		d.press("y")
		d.soon()
		d.sees("Running now", "Service scan on 10.0.0.5", "Skipped for you to decide", "Anything outside the brief is skipped, never tried.", "pause", "stop everything", "take over")
		d.hides("Approve this step?")
		d.picture("autonomous")

		// The operator is away when it ends.
		d.world.AI.Does("propose_finding", `{"title":"SSH accepts passwords","summary":"The service offers password logins.","severity":"low","uncertain":"Nobody tried one","evidence":["E-002"],"host":"10.0.0.5","port":22}`).
			Does("finish_step", `{"number":1,"state":"done"}`).Does("finish_step", `{"number":2,"state":"skipped","result":"not allowed"}`).Does("finish_goal", `{"summary":"Port 80 is new."}`)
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
		d.world.AI.Does("propose_plan", alonePlan)
		d.press("ctrl+s")
		d.soon()
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("start_step", `{"number":1}`).Does("run_action", scan)
		d.press("ctrl+s", "y")
		d.soon()
		d.press("p")
		d.soon()
		d.sees("Stands still: you paused it", "go on")
		d.hides("While you were away")
		d.world.AI.Does("start_step", `{"number":1}`).Does("run_action", strings.Replace(scan, "0.5", "0.6", 1))
		d.press("p")
		d.soon()
		d.press("t")
		d.sees("Take over?")
		d.press("y")
		d.soon()
		d.sees("Assist", "Stands still", "go on")
		d.world.AI.Does("start_step", `{"number":1}`).Does("run_action", strings.Replace(scan, "0.5", "0.7", 1))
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
		d.world.AI.Does("propose_plan", alonePlan)
		d.press("ctrl+s")
		d.soon()
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("start_step", `{"number":1}`).Does("run_action", scan)
		d.press("ctrl+s", "y")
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
		d.sees("Change the brief", "The scope changed, so look at every line again.", "10.0.0.10, 10.0.0.20")
		d.press("down", "enter", "up", "enter")
		d.sees("Change the brief", "1 hour")
		d.world.AI.Says("I go on.").Says("I wait.")
		n := d.world.AI.Requests()
		d.press("ctrl+s")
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
		d.world.AI.Does("propose_plan", alonePlan)
		d.press("ctrl+s")
		d.soon()
		release := d.world.Hold()
		defer release()
		d.world.AI.Does("start_step", `{"number":1}`).Does("run_action", scan)
		d.press("ctrl+s", "y")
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

func TestNoAutonomousWithoutTheGateway(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.press("m")
		d.sees("Not here: nothing works alone without Rogue’s firewall")
		d.press("down", "down", "enter")
		d.sees("Nothing works alone without Rogue’s firewall")
		if d.m.work.snap.Mode != "Direct" || strings.Contains(d.text(), "What should it do?") {
			t.Error("the brief opened")
		}
	})
}
