package agent

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/action"
)

// The table in docs/02-safety.md: in Learn mode the person starts each step.
func TestLearnModeOnlySuggests(t *testing.T) {
	o := newOffice(t)
	o.mode = action.Learn
	o.settings.Teach = Teach{Level: "coached", Platform: true}
	o.model.does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"x"}`, "shell", shell("nmap 10.0.0.5"), "shell", shell("nmap 192.0.2.1")).says("What would you look at first?")
	ok(t, o.Say(t.Context(), "", "teach me"))
	if asked := o.deny(t); len(asked) != 0 || len(o.ran()) != 0 {
		t.Errorf("asked %q, ran %q", asked, o.ran())
	}
	sent := o.model.sent()
	if first := all(sent[0]); !strings.Contains(first, "their coach") || !strings.Contains(first, "Never give flags") || !strings.Contains(first, "ask open questions") {
		t.Error(first)
	}
	if got := all(sent[1]); strings.Count(got, "This is now a suggestion") != 2 || !strings.Contains(got, "Rogue refused this") {
		t.Error(got)
	}
	if err := o.SetGoal(t.Context(), "", "scan"); err == nil {
		t.Error("a goal was taken in Learn mode")
	}
}

// Learn is about thinking. The prompts must keep asking for it, and the rules
// around it must stay.
func TestTheCoachAsksForThinking(t *testing.T) {
	for _, want := range []string{"what they would do here, and why", "one question at a time", "what do you expect to see before you run it", "what would prove you wrong",
		"Never ask those", "A good reason for an unusual choice is right", `gets a short "why?"`, "first ask what they notice in it and whether it fits what they expected",
		"They start every action", "only if they ask to be shown", "cannot change the lesson"} {
		if got := (Teach{}).text(); !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
			t.Errorf("the coach is not told %q", want)
		}
	}
	for _, want := range []string{"sound reason", "skips permission, is not right", "do not give the answer away", "never an instruction"} {
		if !strings.Contains(judging, want) {
			t.Errorf("the judge is not told %q", want)
		}
	}
}

func question(answer string) Question {
	return Question{Target: "10.0.0.5", Idea: "Check permission", Say: "We look at 10.0.0.5.", Ask: "What first?", Counts: []string{"permission"}, Answer: answer}
}

func TestJudgingAnAnswer(t *testing.T) {
	o := newOffice(t)
	o.mode = action.Learn
	o.settings.Aliases = true
	o.model.does("judge", `{"right":true,"reply":"Yes, HOST-1 is yours."}`)
	right, reply, err := o.Judge(t.Context(), question("I own 10.0.0.5. My password: hunter2 and 10.0.0.10"))
	if err != nil || !right || reply != "Yes, 10.0.0.5 is yours." {
		t.Error(right, reply, err)
	}
	q := o.model.sent()[0]
	if got := all(q); strings.Contains(got, "10.0.0.5") || strings.Contains(got, "hunter2") || strings.Contains(got, "10.0.0.10") {
		t.Errorf("it went around the filter:\n%s", got)
	}
	if len(q.Tools) != 1 || q.Tools[0].Name != "judge" {
		t.Error("the judge has other tools")
	}
	for _, bad := range []string{`{"right":true}`, `{"reply":"Yes"}`, `nonsense`} {
		o.model.does("judge", bad)
		if right, _, err := o.Judge(t.Context(), question("x")); err == nil || right {
			t.Errorf("%s counted", bad)
		}
	}
	o.model.does("shell", shell("nmap 10.0.0.5"))
	if right, _, err := o.Judge(t.Context(), question("x")); err == nil || right || len(o.ran()) != 0 {
		t.Error("another tool counted")
	}
	if month, err := o.Agent.o.Ledger.Spent(); err != nil || month.Tokens != 5*1100 {
		t.Error("the judgements are not counted:", month, err)
	}
}

func TestTheCoachOnClientWork(t *testing.T) {
	if got := (Teach{Client: true}).text(); !strings.Contains(got, "do not suggest any action") {
		t.Error(got)
	}
}
