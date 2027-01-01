package action

import (
	"testing"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

func TestAlwaysAllowIsNarrow(t *testing.T) {
	r := Request{Actor: Agent, Mode: PlanMode, Kind: ServiceScan, Targets: at("10.0.0.5"), Fields: map[string]string{"target": "10.0.0.5", "ports": "100"}}
	g, ok := r.Allowance(map[string]int{"ports": 100})
	if !ok {
		t.Fatal("a scan in scope cannot be allowed")
	}
	r.Grants = []Grant{g}
	decide(t, "the same again", r, Run)
	for name, change := range map[string]func(*Request){
		"more ports":        func(r *Request) { r.Fields = map[string]string{"target": "10.0.0.5", "ports": "101"} },
		"another host":      func(r *Request) { r.Targets = at("10.0.0.6") },
		"another kind":      func(r *Request) { r.Kind = UDPScan },
		"cut off before":    func(r *Request) { r.Interrupted = true },
		"nobody knows":      func(r *Request) { r.Verdict = scope.Pending },
		"guessing":          func(r *Request) { r.Effects = cmdscan.GuessesPasswords },
		"its own command":   func(r *Request) { r.Kind, r.Programs = Command, []string{"nmap"} },
		"two hosts at once": func(r *Request) { r.Targets = at("10.0.0.5", "10.0.0.6") },
	} {
		q := r
		change(&q)
		decide(t, name, q, Ask)
	}
	for name, change := range map[string]func(*Request){
		"command":   func(r *Request) { r.Kind = Command },
		"intrusive": func(r *Request) { r.Effects = cmdscan.Exploits },
		"unclear":   func(r *Request) { r.Verdict = scope.Unclear },
		"operator":  func(r *Request) { r.Actor = Operator },
		"mode":      func(r *Request) { r.Mode = AutoMode },
		"many":      func(r *Request) { r.Targets = at("10.0.0.5", "10.0.0.6") },
		"none":      func(r *Request) { r.Targets = nil },
	} {
		q := r
		change(&q)
		if _, ok := q.Allowance(nil); ok {
			t.Errorf("%s can always be allowed", name)
		}
	}
	r.SaidNo = true
	decide(t, "a no counts more", r, Refuse)
}

// A no also covers a script whose targets Rogue cannot read.
func TestNoCoversTextInsideACommand(t *testing.T) {
	r := Request{Actor: Agent, Mode: PlanMode, Kind: Command, Programs: []string{"bash"}, Verdict: scope.Unclear, Text: "bash -c 'nmap 10.0.0.5'"}
	decide(t, "nothing declined", r, Ask)
	r.Declined = []Decline{{Kind: ServiceScan, Target: "10.0.0.5"}}
	decide(t, "inside bash", r, Refuse)
	r.Text = "bash -c 'nmap 10.0.0.6'"
	decide(t, "another host", r, Ask)
	r.Text, r.Programs = "curl $X/10.0.0.5", []string{"curl"}
	decide(t, "another kind", r, Ask)
}

// The agent's password guessing gets the same question as the operator's own.
func TestAgentAndLockedAccounts(t *testing.T) {
	r := Request{Actor: Agent, Mode: PlanMode, Kind: Command, Programs: []string{"hydra"}, Targets: at("10.0.0.5"), Effects: cmdscan.GuessesPasswords | cmdscan.ManyPasswords}
	if d := Decide(r); d.Answer != Ask || d.Confirm != LockWarning {
		t.Errorf("%+v", d)
	}
}
