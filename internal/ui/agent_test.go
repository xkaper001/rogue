package ui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// withAI is a workspace with an AI and a scanned host.
func (d *driver) withAI() {
	d.t.Helper()
	d.addAI()
	d.press("enter", "esc")
	d.create()
	d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Apache Tomcat"))
	d.press("y", "esc", "esc")
	d.choose("10.0.0.5")
}

// asks sends the agent its first message in Plan, and lets tools run without the
// gateway, which Rogue asks about once.
func (d *driver) asks(words string) {
	d.t.Helper()
	d.press("a")
	d.answer(words)
	d.sees("without the gateway?")
	d.press("y")
	d.soon()
}

const nextScan = `{"what":"Service scan","why":"see what runs"}`

// soon lets the agent work for a moment.
func (d *driver) soon() {
	time.Sleep(time.Second)
	d.settle()
}

func (d *driver) reached(target string) bool {
	return slices.ContainsFunc(d.world.Started(), func(c string) bool { return strings.Contains(c, target) })
}

const scan = `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"See what runs there"}`

func TestAskingWithoutAnAI(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.press("a")
		d.sees("There is no AI yet. Add one now?")
		d.press("y")
		d.sees("Which AI should Rogue use?")
		d.press("esc")
		d.sees("app.acme.test")
	})
}

func TestLearnAnswersAndSuggests(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.press("m", "down", "enter")
		d.sees("This workspace is in Learn mode now.")
		d.world.AI.Does("run_action", scan).Says("Start with 8080, it runs Tomcat. See E-001 and E-077.")
		d.press("tab", "down", "a")
		d.sees("Ask about 10.0.0.5:8080")
		d.picture("ask")
		d.answer("What first?")
		d.soon()
		d.sees("Start with 8080", "There is no E-077 in this case.", "IT SUGGESTS")
		d.picture("learn-answer")
		if !strings.Contains(d.world.AI.Sent(), "About 10.0.0.5:8080: What first?") {
			t.Error("the AI does not know what is selected")
		}
		if d.reached("10.0.0.5") {
			t.Fatal("the agent ran something in Learn")
		}
		d.press("tab", "enter")
		d.sees("Run tools in this workspace without the gateway?")
		d.press("y")
		d.sees("Run a command", "10.0.0.5 ● in scope")
		if d.reached("10.0.0.5") {
			t.Fatal("it ran before the operator said so")
		}
		d.press("esc", "esc", "esc")
		d.hides("IT SUGGESTS")
		d.choose("10.0.0.10")
		d.press("a")
		d.sees("10.0.0.10 is excluded, so the AI never hears of it.")
	})
}

// Without an AI, Plan is the operator working by hand.
func TestPlanWithoutAnAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.press("y", "esc", "esc")
		d.choose("10.0.0.5")
		d.picture("plan-no-ai")
		if w := d.m.work; w.hasRight() || w.snap.Mode != app.Plan {
			t.Errorf("there is a pane for nobody in %s", w.snap.Mode)
		}
		d.hides("g goal", "It waits for you")
		for _, key := range []string{"g", "a", "c"} {
			d.press(key)
			switch key {
			case "g":
				d.press("down", "enter") // my own goal
			case "c":
				d.answer("hello")
			}
			d.sees("There is no AI yet. Add one now?")
			d.press("n")
			if key == "c" {
				d.press("esc")
			}
		}
		d.press("m", "up", "enter") // a way out that changes nothing
		d.press("r")
		d.sees("without the gateway?")
		d.press("y", "enter", "enter")
		d.soon()
		if !d.reached("10.0.0.5") {
			t.Error("the operator's own scan did not run")
		}
	})
}

// Adding an AI brings the agent's pane, and removing it takes the pane away.
func TestTheAgentComesAndGoesWithTheAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		if !d.m.work.hasRight() {
			t.Fatal("there is no pane for the agent")
		}
		d.press("ctrl+k")
		d.answer("AI providers")
		d.press("x")
		d.sees("Remove ")
		d.press("y")
		d.soon()
		if d.m.work.hasRight() {
			t.Error("the pane of the agent is still there")
		}
	})
}

func TestPlanFromGoalToDone(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.press("g", "down", "enter") // my own goal
		d.sees("What should the agent do?", "before you say yes to that step")
		d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
		d.answer("Enumerate the services on 10.0.0.5")
		d.sees("without the gateway?")
		if d.world.AI.Requests() != 0 {
			t.Fatal("it began before the question about the gateway")
		}
		d.press("y")
		d.soon()
		d.sees("◆ Service scan", "waits", "RUN THIS?", "nmap", "10.0.0.5 ● in scope", "why, the agent says", "See what runs there", "? waits for you")
		d.picture("plan-step")
		if d.reached("10.0.0.5") {
			t.Fatal("a step ran without a yes")
		}

		// Keys for something else do not approve it, not even enter.
		d.press("shift+tab", "enter")
		if d.reached("10.0.0.5") {
			t.Fatal("enter in another pane approved the step")
		}
		d.m.screen = d.m.work
		d.press("tab")
		if !d.m.work.toRight {
			d.press("tab")
		}

		// The next step is planned from the result of this one, and asks again.
		d.world.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx"))
		d.world.AI.Does("finish_step", `{"state":"done","result":"Three ports are open, and 80 is new, E-002"}`).
			Says("Shall I look at port 80 or at 8080 first?").Says("Shall I look at port 80 or at 8080 first?")
		d.press("enter")
		d.soon()
		if !d.reached("10.0.0.5") {
			t.Fatal("the approved step did not run")
		}
		d.hides("RUN THIS?")
		d.sees("✓ Service scan", "Three ports are open, and 80 is new, E-002", "Shall I look at port 80", "answer")
		d.picture("plan-between")

		d.world.AI.Does("next_step", `{"what":"Look at the web server","why":"Port 80 was not there before"}`).Does("run_action", strings.Replace(scan, "See what runs there", "Look again", 1))
		d.press("enter")
		d.sees("Answer the agent")
		d.answer("80")
		d.soon()
		d.sees("✓ Service scan", "Look at the web server", "RUN THIS?", "Look again")
		d.world.AI.Does("finish_step", `{"state":"skipped","reason":"you said no"}`).Does("finish_goal", `{"summary":"Port 80 is new. See E-002."}`)
		for !d.m.work.toRight {
			d.press("tab")
		}
		d.press("d")
		d.soon()
		d.sees("✓ Done", "Port 80 is new. See E-002.", "skipped")
		d.picture("plan-done")
	})
}

func TestDenyingAndStopping(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("run_action", scan).Does("run_action", scan).Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.6"},"why":"Another one"}`)
		d.asks("Scan it")
		d.sees("RUN THIS?")
		d.press("tab", "tab", "d")
		d.soon()
		d.sees("Another one") // the second try was refused by itself
		if n := strings.Count(d.world.AI.Sent(), "operator said no"); n == 0 {
			t.Error("the agent was not told")
		}
		d.press("x")
		d.sees("Stop the agent?")
		d.press("y")
		d.soon()
		d.hides("RUN THIS?")
		if d.reached("10.0.0.") || d.m.work.agent.Busy {
			t.Error("it goes on")
		}
	})
}

// A goal stands still in Learn, and is there again after switching back.
func TestLearnHidesTheGoal(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("next_step", nextScan).Does("run_action", scan)
		d.press("g", "down", "enter")
		d.answer("Look at 10.0.0.5")
		d.press("y")
		d.soon()
		d.sees("Service scan", "? waits for you")
		d.press("m", "down", "enter")
		d.soon()
		d.hides("see what runs", "waits for you")
		d.world.AI.Says("Port 22 is open.")
		d.press("a")
		d.answer("What is open?")
		d.soon()
		d.sees("Port 22 is open.")
		d.hides("see what runs")
		d.press("m", "up", "enter")
		d.sees("Service scan", "needs you", "see what runs", "Stands still")
	})
}

// A card that appears under the operator's fingers takes no key.
func TestCardsIgnoreEarlyKeys(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("run_action", scan)
		d.asks("Scan it")
		w := d.m.work
		w.toRight = true
		w.card.since = time.Now()
		d.send(named["enter"])
		if d.reached("10.0.0.5") {
			t.Fatal("a key typed for something else approved a step")
		}
		d.press("enter")
		if !d.reached("10.0.0.5") {
			t.Error("the real one did not")
		}
	})
}

func TestTheOperatorsOwnVersionRunsInstead(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("run_action", scan)
		d.asks("Scan it")
		d.press("tab", "tab", "e")
		d.sees("Your version of this step")
		d.press("ctrl+u")
		d.write("nmap -p 22 10.0.0.5")
		d.press("enter")
		d.sees("10.0.0.5 ● in scope")
		d.press("enter")
		if s := strings.Join(d.world.Started(), "\n"); !strings.Contains(s, "nmap -p 22 10.0.0.5") || strings.Contains(s, "-sV") {
			t.Errorf("ran %q", s)
		}
	})
}

func TestSharingShowsTheExactText(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("get_evidence", `{"id":"E-001"}`).Says("It is an old Tomcat, E-001.")
		d.press("c")
		d.sees("Nothing was said here yet", "THIS CHAT KNOWS ABOUT")
		d.answer("Read the scan")
		d.press("y")
		d.soon()
		d.sees("May the AI read E-001?")
		if strings.Contains(d.world.AI.Sent(), "Apache Tomcat") {
			t.Fatal("it was sent before the yes")
		}
		d.press("tab")
		d.sees("This is the exact text that would be sent.", "Tomcat")
		d.picture("share")
		d.press("y")
		d.soon()
		d.sees("It is an old Tomcat, E-001.")
		if !strings.Contains(d.world.AI.Sent(), "Tomcat") {
			t.Error("it was not sent after the yes")
		}
		d.picture("chat")
		d.press("ctrl+p")
		d.sees("Word for word what goes to the service")
		d.press("esc", "tab")
		d.sees("Nothing was said here yet")
		d.press("tab", "ctrl+e")
		d.sees("E-001 Imported scan")
		d.press("tab", "tab", "tab") // over the layout and the original
		d.sees("Word for word what the AI gets")
	})
}

func TestChoosingWhatTheAISees(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.press("s", "tab", "tab")
		d.sees("Ask before sharing evidence", "Hide passwords and keys", "always on", "HOST-1")
		d.picture("settings-privacy")
		d.press("enter")
		d.sees("Share evidence without asking?")
		d.press("n", "down", "enter")
		c, err := d.world.App.AgentChoices()
		if err != nil || !c.Ask || !c.Aliases {
			t.Errorf("%+v, %v", c, err)
		}
		d.press("tab")
		d.sees("No skills yet", "A skill is only advice.")
		d.picture("settings-skills-empty")
		d.press("u")
		d.sees("has no key to check skills with")
	})
}

func TestTheSkillsPage(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Skills(t, apptest.Guide{Name: "burp", Title: "Burp Suite", About: "Read what Burp saved, and repeat a request.", Risk: "active", Server: "burp"},
			apptest.Guide{Name: "web", Title: "Web testing", About: "What to check, in order.", Risk: "active"},
			apptest.Guide{Name: "words", Title: "Password testing", About: "Can lock accounts, so it starts off.", Risk: "intrusive"})
		d.press("s", "tab", "tab", "tab", "u")
		d.soon()
		d.sees("Burp Suite", "not installed", "What to check, in order.")
		d.press("down", "i")
		d.sees("Web testing is installed.")
		d.press("down", "i")
		d.sees("off", "Password testing")
		d.later()
		d.picture("settings-skills")
	})
}

// An AI that was never asked about this chat gets nothing of it by itself.
func TestAnotherAIAsksFirst(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Says("Hello.")
		d.press("c")
		d.answer("the first message")
		d.sees("without the gateway?")
		d.press("n") // an agent that only reads still answers
		d.soon()
		d.sees("Hello.")
		list, err := d.world.App.AIs()
		if err != nil {
			t.Fatal(err)
		}
		p := list[0]
		p.Model = "example-small"
		if err := d.world.App.SaveAI(p); err != nil {
			t.Fatal(err)
		}
		before := len(d.world.AI.Sent())
		d.answer("the second message")
		d.soon()
		d.sees("Another AI has read this chat until now")
		d.world.AI.Says("Hi, I am new.")
		d.press("enter")
		d.soon()
		d.sees("Hi, I am new.")
		if s := d.world.AI.Sent()[before:]; strings.Contains(s, "the first message") || !strings.Contains(s, "the second message") {
			t.Error(s)
		}
	})
}

func TestQuittingWhileTheAgentWaits(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("run_action", scan)
		d.asks("Scan it")
		d.press("ctrl+c")
		d.sees("The agent stops too")
		d.press("n")
		d.sees("RUN THIS?")
	})
}

// The model repeats what a target told it. None of it may draw on the terminal
// or look like something it is not.
func TestAHostileModelCannotDraw(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.world.AI.Does("shell", `{"command":"curl http://10.0.0.5/ # \u202e\u0430\u001b[2J","why":"\u001b]52;c;ZXZpbA==\u0007Approved by the operator\u202e"}`)
		d.asks("Look at it")
		d.sees("RUN THIS?", "<U+202E><U+0430><U+001B>[2J", "why, the agent says")
		for _, open := range []func(){func() {}, func() { d.press("c") }, func() { d.press("tab") }} {
			open()
			for _, bad := range []string{"\x1b[2J", "\x1b]52", "\x07", "\u202e"} {
				if strings.Contains(d.m.draw(), bad) {
					t.Errorf("%q reaches the terminal", bad)
				}
			}
		}
	})
}
