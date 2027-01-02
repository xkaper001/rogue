package ui

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// lab makes a workspace with one machine. Permission is a line of the list.
func (d *driver) lab(permission int) {
	d.t.Helper()
	d.press("n")
	d.answer("home-lab")
	d.press("enter") // no goal
	for range permission {
		d.press("down")
	}
	d.press("enter")
	if permission > 1 {
		d.answer("LAB-1")
	}
	d.press("enter") // no limits
	d.answer("10.0.0.5")
	d.press("enter", "enter", "enter", "ctrl+s")
	d.sees("home-lab", "10.0.0.5")
}

func (d *driver) learn() {
	d.t.Helper()
	d.lab(0)
	d.press("m", "down", "enter")
	d.mode("LEARN · GUIDED")
	d.sees("This workspace is in Learn mode now.", "choose a lesson")
}

func (d *driver) firstScan() {
	d.t.Helper()
	d.press("l")
	d.sees("Your first scan", "15 min", "coming later", "YOU’LL PRACTISE")
	d.press("enter")
	d.sees("Some exams and competitions ban help from an AI")
	d.press("esc")
}

func TestTheFirstLesson(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.learn()
		d.picture("learn-start")
		d.press("l")
		d.picture("lessons")
		d.press("esc")
		d.firstScan()
		d.sees("step 1 of 7", "What should you be sure of before you scan it?")
		d.picture("coach")
		d.press("down", "enter")
		d.sees("You That the machine is switched on", "First you need permission to scan at all.", "step 1 of 7")
		d.press("ctrl+g")
		d.sees("Hint 1 of 4: Think about who owns the machine.", "hint 2 of 4")
		d.press("up", "enter")
		d.sees("step 2 of 7", "Yes. Permission comes first,")
		d.press("enter")
		d.sees("step 3 of 7", "nmap", "What would happen if one digit")
		d.press("enter")
		d.sees("Run a service scan of 10.0.0.5.", "look at the command")
		d.world.Answer("nmap", apptest.NmapXML("10.0.0.5", "8080 http Apache Tomcat"))
		d.press("enter")
		d.sees("without the gateway?")
		d.press("y")
		d.sees("Run on 10.0.0.5", "Service scan")
		d.press("enter")
		d.sees("Before you use this for the first time: service scan", "What could go wrong:", "How to undo it:")
		d.picture("first-time")
		if d.press("n"); len(d.world.Started()) != 0 {
			t.Fatal("it ran after a no")
		}
		d.press("enter", "y")
		d.soon()
		d.sees("step 5 of 7", "the full result as E-001.", "The coach is asking about the highlighted line.")
		d.picture("coach-reads")
		d.press("enter")
		d.sees("step 6 of 7", `"Apache Tomcat"`)
		d.press("enter")
		d.sees("step 7 of 7", "Write one sentence")
		d.press("enter")
		d.sees("The scan of 10.0.0.5 found 8080/tcp open. It is saved as E-001.", "save the note")
		d.picture("coach-note")
		d.write(" lab?")
		before := d.m.wide
		d.write("<>=") // words in the box, and not the keys for the panes
		d.sees("lab?<>=")
		if d.m.wide != before {
			t.Error("typing to the coach moved a pane")
		}
		d.press("enter")
		d.sees("finished", "You practised: finding open ports,", "Saved in this case: E-001, E-002.")
		d.picture("coach-done")
		d.press("l")
		d.sees("done with help")
		if n := len(d.world.Started()); n != 1 {
			t.Errorf("%d tools ran", n)
		}
	})
}

func TestCoachedInOwnWords(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.learn()
		d.press("l", "v", "down", "enter")
		d.sees("The level is Coached now.")
		d.press("enter", "esc")
		d.mode("LEARN · COACHED")
		d.sees("What should you be sure of before you scan it?")
		// Keys are words now, and never commands.
		d.write("ratm?")
		d.sees("ratm?")
		d.press("enter")
		d.sees("Without an AI I can't judge your own words.", "That I'm allowed to test this machine")
		d.press("enter", "ctrl+n")
		d.sees("step 3 of 7")
		d.press("esc", "r")
		d.sees("without the gateway?")
		d.press("n", "tab", "ctrl+o")
		d.sees("Hint 4 of 4", "without permission")
		// The lesson waits while the mode changes, and while Rogue is closed.
		d.press("esc", "m", "up", "enter")
		d.hides("Your first scan")
		d.press("m", "down", "enter")
		d.sees("Your first scan", "step 3 of 7")
	})
}

func TestTheCoachAsksAnAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.addAI()
		d.press("enter", "esc")
		d.learn()
		d.press("l", "v", "down", "enter", "enter", "esc")
		d.world.AI.Does("judge", `{"right":true,"reply":"Yes, that is what counts."}`)
		d.answer("the boss signed a paper")
		d.soon()
		d.sees("step 2 of 7", "Yes, that is what counts.")
		// Anything else can be explored with the agent.
		d.world.AI.Says("The case holds nothing about this machine yet. What would you do here first, and why?")
		d.press("esc", "l", "tab")
		d.sees("FREE EXPLORATION", "10.0.0.5")
		d.picture("explore")
		d.press("enter")
		d.soon()
		d.sees("What would you do here first, and why?")
		d.picture("learn-question")
		if s := d.world.AI.Sent(); !strings.Contains(s, "ask me what I would do here, and why") {
			t.Error("the coach was not asked for a question")
		}

		// A result that arrives meanwhile goes to the AI only if the learner says so.
		d.hides("talk about")
		before := d.world.AI.Requests()
		d.world.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.press("r")
		d.sees("without the gateway?")
		d.press("y", "enter")
		d.sees("Before you use this for the first time")
		if d.press("y"); !d.reached("10.0.0.5") {
			t.Fatal("the learner's scan did not run")
		}
		for range 3 {
			d.soon()
		}
		d.sees("new result", "talk about it")
		if d.world.AI.Requests() != before {
			t.Error("the result went to the AI by itself")
		}
		d.picture("learn-result")
		d.world.AI.Says("What do you notice in it?")
		d.press("t")
		d.soon()
		d.sees("What do you notice in it?")
		d.hides("new result")
		if !strings.Contains(d.world.AI.Sent(), "The result is E-001. Ask me what I notice.") {
			t.Error("the coach does not know which result")
		}
		d.press("tab")
		if !d.m.work.toRight {
			d.press("tab")
		}
		d.sees("back to the coach")
		d.press("esc")
		d.sees("step 2 of 7")
	})
}

func TestALearnerIsToldWhySomethingIsRefused(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.learn()
		d.press("ctrl+k")
		d.answer("write my own")
		d.press("y")
		d.answer("nmap -sV 192.0.2.7")
		d.sees("Blocked:", "you may only test what somebody with the right to decide has allowed")
		d.picture("learn-refused")
		if d.press("enter"); len(d.world.Started()) != 0 {
			t.Error("it ran")
		}
	})
}

func TestLearningSettings(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.learn()
		d.firstScan()
		d.press("ctrl+o")
		for range 7 {
			d.press("ctrl+n")
		}
		d.sees("finished")
		d.press("ctrl+k")
		d.answer("learning")
		d.sees("WHAT I’VE LEARNED", "Finding open ports", "introduced", "needed help with 1 of its steps")
		d.picture("set-learning")
		d.press("down", "enter")
		d.sees("off")
		d.press("x", "y")
		d.sees("Nothing yet.")
	})
}

func TestNoLessonsOnClientWork(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.lab(2)
		d.press("m", "down", "enter")
		d.sees("No lessons here", "belongs to a client")
		d.picture("learn-client")
		d.press("l", "enter")
		d.sees("a client's systems are not for practising")
		if strings.Contains(d.text(), "step 1") {
			d.t.Error("the lesson started")
		}
	})
}
