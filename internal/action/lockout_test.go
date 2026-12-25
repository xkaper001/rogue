package action

import (
	"testing"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

func TestOperatorIsWarnedAboutLockingAccounts(t *testing.T) {
	const many = cmdscan.GuessesPasswords | cmdscan.ManyPasswords
	for _, c := range []struct {
		effects cmdscan.Effect
		verdict scope.Verdict
		want    Answer
		warn    bool
	}{
		{many, scope.InScope, Ask, true},
		{many, scope.Unclear, Ask, true},
		{many, scope.NotApproved, TypeHost, true},
		{many, scope.Refused, Refuse, false},
		{cmdscan.GuessesPasswords, scope.InScope, Run, false}, // a single login
		{cmdscan.Exploits, scope.InScope, Run, false},
		{0, scope.InScope, Run, false},
	} {
		d := Decide(Request{Actor: Operator, Mode: Direct, Kind: Command, Effects: c.effects, Verdict: c.verdict})
		if d.Answer != c.want || (d.Confirm == LockWarning) != c.warn {
			t.Errorf("%v %v: %+v", c.effects, c.verdict, d)
		}
	}
	if LockWarning != "This may lock accounts. Does the client allow it?" {
		t.Error("the owner chose this wording")
	}
}

func TestPasswordGuessingIsOffInABriefByDefault(t *testing.T) {
	r := Request{Actor: Agent, Mode: Autonomous, Kind: Command, Gateway: true, Verdict: scope.InScope, Effects: cmdscan.GuessesPasswords | cmdscan.ManyPasswords, Brief: &Brief{Commands: true}}
	if d := Decide(r); d.Answer != Skip {
		t.Errorf("%+v", d)
	}
	r.Brief.Passwords = true
	if d := Decide(r); d.Answer != Run {
		t.Errorf("%+v", d)
	}
}
