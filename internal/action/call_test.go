package action

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

func call(mode Mode, change func(*Request)) Request {
	r := Request{Actor: Agent, Mode: mode, Kind: Call, Label: Active, Web: true, Covered: true, Gateway: true,
		Targets: []scope.Target{{Host: "app.acme.test", Web: true, Ports: []uint16{443}}}}
	if change != nil {
		change(&r)
	}
	return r
}

func TestCalls(t *testing.T) {
	brief := &Brief{Kinds: Kinds(), Commands: true, Passwords: true, Exploits: true}
	for name, x := range map[string]struct {
		r    Request
		want Answer
	}{
		"passive in Learn":           {call(Learn, func(r *Request) { r.Label, r.Targets = Passive, nil }), Run},
		"passive in Plan":            {call(PlanMode, func(r *Request) { r.Label, r.Targets = Passive, nil }), Run},
		"passive with a target":      {call(PlanMode, func(r *Request) { r.Label = Passive }), Ask},
		"no label":                   {call(PlanMode, func(r *Request) { r.Label = "" }), Ask},
		"active asks":                {call(PlanMode, nil), Ask},
		"intrusive asks":             {call(PlanMode, func(r *Request) { r.Label = Intrusive }), Ask},
		"unclear asks":               {call(PlanMode, func(r *Request) { r.Verdict, r.Targets = scope.Unclear, nil }), Ask},
		"learn":                      {call(Learn, nil), Suggest},
		"learn on client work":       {call(Learn, func(r *Request) { r.ForClient = true }), Refuse},
		"excluded":                   {call(PlanMode, func(r *Request) { r.Verdict = scope.Refused }), Refuse},
		"outside the scope":          {call(PlanMode, func(r *Request) { r.Verdict = scope.NotApproved }), Refuse},
		"no VPN":                     {call(PlanMode, func(r *Request) { r.VPNDown = true }), Hold},
		"alone":                      {call(AutoMode, func(r *Request) { r.Brief = brief }), Skip},
		"alone, unclear":             {call(AutoMode, func(r *Request) { r.Brief, r.Verdict = brief, scope.Unclear }), Skip},
		"alone, outside the gateway": {call(AutoMode, func(r *Request) { r.Brief, r.Covered = brief, false }), Skip},
		"alone, only reading":        {call(AutoMode, func(r *Request) { r.Label, r.Targets = Passive, nil }), Run},
	} {
		if d := Decide(x.r); d.Answer != x.want {
			t.Errorf("%s: %+v", name, d)
		}
		if _, ok := x.r.Allowance(nil); ok {
			t.Errorf("%s can always be allowed", name)
		}
	}
	if CallsWorkAlone {
		t.Error("Burp works alone, which needs the test in docs/17-burp-test.md first")
	}
	if d := Decide(call(AutoMode, func(r *Request) { r.Brief = brief })); !strings.Contains(d.Reason, "Burp has not passed its test") {
		t.Error(d.Reason)
	}
	if call(PlanMode, func(r *Request) { r.Effects = cmdscan.Exploits }).Risk() != Intrusive {
		t.Error("a request that changes data is not intrusive")
	}
}

// A no to one way of sending a web request is a no to the others.
func TestADeclinedCallStaysDeclined(t *testing.T) {
	burp := call(PlanMode, nil)
	curl := Request{Actor: Agent, Mode: PlanMode, Kind: Command, Programs: []string{"curl"}, Text: "curl https://app.acme.test", Targets: burp.Targets, Gateway: true}
	page := Request{Actor: Agent, Mode: PlanMode, Kind: PageCheck, Targets: burp.Targets, Gateway: true}
	scan := Request{Actor: Agent, Mode: PlanMode, Kind: ServiceScan, Targets: burp.Targets, Gateway: true}
	other := call(PlanMode, func(r *Request) { r.Web, r.Covered = false, false })
	hidden := call(PlanMode, func(r *Request) {
		r.Web, r.Targets, r.Verdict, r.Text = false, nil, scope.Unclear, `{"place":"https://app.acme.test/x"}`
	})
	for _, x := range []struct {
		no, next Request
		want     Answer
	}{
		{burp, curl, Refuse}, {burp, page, Refuse}, {burp, burp, Refuse}, {burp, other, Refuse}, {burp, hidden, Refuse}, {burp, scan, Ask},
		{curl, burp, Refuse}, {page, burp, Refuse}, {scan, burp, Ask}, {scan, other, Refuse}, {other, burp, Refuse},
	} {
		x.next.Declined = DeclinesFrom(x.no)
		if d := Decide(x.next); d.Answer != x.want {
			t.Errorf("%s after a no to %s: %+v", x.next.Kind, x.no.Kind, d)
		}
	}
}
