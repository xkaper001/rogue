package action

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

func at(addrs ...string) []scope.Target {
	var out []scope.Target
	for _, a := range addrs {
		if p, err := scope.ParseCIDR(a); err == nil {
			out = append(out, scope.Target{Addrs: p})
		} else if p, err := scope.ParseAddr(a); err == nil {
			out = append(out, scope.Target{Addrs: scope.Single(p)})
		} else if p, err := scope.ParsePattern(a); err == nil {
			out = append(out, scope.Target{Addrs: p})
		} else {
			out = append(out, scope.Target{Host: a})
		}
	}
	return out
}

func decide(t *testing.T, name string, r Request, want Answer) {
	t.Helper()
	got := Decide(r)
	if got.Answer != want {
		t.Errorf("%s: %s (%s), want %s", name, got.Answer, got.Reason, want)
	}
	if got.Answer != Run && got.Reason == "" {
		t.Errorf("%s: %s without a reason", name, got.Answer)
	}
}

// The table under "Who gets asked" in docs/02-safety.md.
func TestAgentTable(t *testing.T) {
	brief := &Brief{Kinds: []Kind{ServiceScan}, Commands: true}
	full := &Brief{Kinds: []Kind{ServiceScan}, Commands: true, Passwords: true, Exploits: true}
	for _, c := range []struct {
		mode                       Mode
		passive, active, intrusive Answer
		brief                      *Brief
	}{
		{Learn, Run, Suggest, Suggest, nil},
		{PlanMode, Run, Ask, Ask, nil},
		{AutoMode, Run, Run, Skip, brief},
		{AutoMode, Run, Run, Run, full},
	} {
		base := Request{Actor: Agent, Mode: c.mode, Kind: ServiceScan, Gateway: true, Brief: c.brief, Targets: at("10.0.0.5")}
		passive := base
		passive.Kind, passive.Targets = ReadCase, nil
		decide(t, string(c.mode)+" passive", passive, c.passive)
		decide(t, string(c.mode)+" active", base, c.active)
		raw := base
		raw.Kind, raw.Effects = Command, cmdscan.GuessesPasswords|cmdscan.Exploits
		decide(t, string(c.mode)+" intrusive", raw, c.intrusive)
	}
}

// Client systems are not for practising. The agent may read and explain, and the
// operator keeps every right they have.
func TestLearningOnClientWork(t *testing.T) {
	r := Request{Actor: Agent, Mode: Learn, Kind: ServiceScan, Gateway: true, ForClient: true, Targets: at("10.0.0.5")}
	decide(t, "a scan", r, Refuse)
	r.Kind, r.Text = Command, "nmap 10.0.0.5"
	decide(t, "a command", r, Refuse)
	r.Grants = []Grant{{Kind: Command, Target: "10.0.0.5"}}
	decide(t, "with a grant", r, Refuse)
	r.Mode, r.Grants = PlanMode, nil
	decide(t, "in Plan", r, Ask)
	r.Mode, r.Actor = Learn, Operator
	decide(t, "the operator", r, Run)
	r.Actor, r.Kind, r.Targets, r.Text = Agent, ReadCase, nil, ""
	decide(t, "reading", r, Run)
}

// One yes covers one action. In Auto nobody says yes, so a step may hold more.
func TestAStepOfPlanHoldsOneAction(t *testing.T) {
	grant := Grant{Kind: ServiceScan, Target: "10.0.0.5"}
	r := Request{Actor: Agent, Mode: PlanMode, Kind: ServiceScan, Gateway: true, StepUsed: true, Targets: at("10.0.0.5"), Grants: []Grant{grant}}
	decide(t, "a second action, even one that is always allowed", r, Refuse)
	if d := Decide(r); d.Reason != OnePerStep {
		t.Error(d.Reason)
	}
	r.Kind, r.Text = Command, "nmap 10.0.0.5"
	decide(t, "a second command", r, Refuse)
	r.Kind, r.Targets, r.Text = ReadCase, nil, ""
	decide(t, "reading", r, Run)
	r.Kind, r.Targets, r.Mode, r.Brief = ServiceScan, at("10.0.0.5"), AutoMode, &Brief{Kinds: []Kind{ServiceScan}}
	decide(t, "in Auto", r, Run)
	r.Actor, r.Mode = Operator, ByHand
	decide(t, "the operator", r, Run)
}

func TestRisk(t *testing.T) {
	for _, c := range []struct {
		r    Request
		want Risk
	}{
		{Request{Kind: ReadCase}, Passive},
		{Request{Kind: ReadCase, Targets: at("10.0.0.5")}, Active}, // it says one thing and does another
		{Request{Kind: WebFingerprint}, Active},
		{Request{Kind: Command}, Active}, // even when it reaches nothing Rogue can see
		{Request{Kind: "made_up"}, Active},
		{Request{Kind: Command, Effects: cmdscan.Exploits}, Intrusive},
		{Request{Kind: Command, Effects: cmdscan.GuessesPasswords}, Intrusive},
	} {
		if got := c.r.Risk(); got != c.want {
			t.Errorf("%+v: %s, want %s", c.r, got, c.want)
		}
	}
}

func TestAgentNeverLeavesScope(t *testing.T) {
	for _, mode := range []Mode{Learn, PlanMode, AutoMode} {
		for verdict, want := range map[scope.Verdict][2]Answer{ // Plan, Auto
			scope.Refused:     {Refuse, Refuse},
			scope.NotApproved: {Refuse, Refuse},
			scope.Pending:     {Ask, Skip},
			scope.Unclear:     {Ask, Skip},
		} {
			r := Request{Actor: Agent, Mode: mode, Kind: Command, Verdict: verdict, Gateway: true,
				Brief: &Brief{Commands: true, Passwords: true, Exploits: true}, Grants: []Grant{{Kind: Command}}}
			w := want[0]
			switch {
			case mode == AutoMode:
				w = want[1]
			case mode != PlanMode && w == Ask:
				w = Suggest
			}
			decide(t, string(mode)+" "+verdict.String(), r, w)
		}
	}
}

func TestOperator(t *testing.T) {
	for verdict, want := range map[scope.Verdict]Answer{
		scope.InScope: Run, scope.Pending: TypeHost, scope.NotApproved: TypeHost, scope.Unclear: Ask, scope.Refused: Refuse,
	} {
		decide(t, verdict.String(), Request{Actor: Operator, Mode: ByHand, Kind: Command, Verdict: verdict}, want)
	}
	// What the agent was told not to do, a person still may.
	decide(t, "declined", Request{Actor: Operator, Kind: ServiceScan, Targets: at("10.0.0.5"),
		Declined: []Decline{{Kind: ServiceScan, Target: "10.0.0.5"}}}, Run)
}

func TestLearnersNeverLeaveTheScope(t *testing.T) {
	for verdict, want := range map[scope.Verdict]Answer{
		scope.InScope: Run, scope.Pending: Refuse, scope.NotApproved: Refuse, scope.Unclear: Ask, scope.Refused: Refuse,
	} {
		decide(t, verdict.String(), Request{Actor: Operator, Mode: Learn, Kind: Command, Verdict: verdict}, want)
	}
}

func TestPermissionAndTimesStopEveryone(t *testing.T) {
	closed := errors.New("testing is not allowed at this time")
	for _, actor := range []Actor{Operator, Agent} {
		for _, mode := range []Mode{Learn, PlanMode, AutoMode} {
			r := Request{Actor: actor, Mode: mode, Kind: ServiceScan, NotNow: closed, Gateway: true, Brief: &Brief{Kinds: []Kind{ServiceScan}}}
			decide(t, string(actor)+" "+string(mode), r, Refuse)
			r.Kind = ReadCase
			decide(t, "passive", r, Run)
		}
	}
}

func TestVPNDropHoldsEveryone(t *testing.T) {
	r := Request{Actor: Operator, Mode: ByHand, Kind: ServiceScan, VPNDown: true}
	decide(t, "operator", r, Hold)
	r.Actor, r.Mode = Agent, PlanMode
	decide(t, "agent", r, Hold)
	r.Verdict = scope.Refused
	decide(t, "an exclusion is still refused", r, Refuse)
	r.Verdict, r.Kind = scope.InScope, ReadCase
	decide(t, "reading the case", r, Run)
}

func TestAutoNeedsTheGatewayAndABrief(t *testing.T) {
	r := Request{Actor: Agent, Mode: AutoMode, Kind: ServiceScan, Brief: &Brief{Kinds: []Kind{ServiceScan}, Commands: true}}
	decide(t, "no gateway", r, Hold)
	r.Gateway = true
	decide(t, "gateway", r, Run)
	r.Stuck = errors.New("the connection was lost")
	decide(t, "something is not working", r, Hold)
	r.Stuck = nil
	r.Kind = UDPScan
	decide(t, "not in the brief", r, Skip)
	r.Brief = nil
	decide(t, "no brief", r, Hold)
	r.Kind, r.Brief = Command, &Brief{Kinds: []Kind{ServiceScan}}
	decide(t, "own commands switched off", r, Skip)
	r.Brief = &Brief{Commands: true, Passwords: true}
	decide(t, "own commands", r, Run)
	r.Effects = cmdscan.Exploits
	decide(t, "only passwords were allowed", r, Skip)
	r.Effects = cmdscan.ChangesThings
	r.Brief.Exploits = true
	decide(t, "an address with delete in it", r, Skip)
	r.Effects, r.Elsewhere = 0, "10.0.0.8"
	decide(t, "something of another machine", r, Skip)
	r.Elsewhere, r.Interrupted = "", true
	decide(t, "it was cut off before", r, Skip)
	r.Interrupted = false
	r.Kind = "made_up"
	decide(t, "unknown kind", r, Skip)
}

func TestUnknownModeAndActorAreNotTrusted(t *testing.T) {
	for _, mode := range []Mode{"yolo", "direct", "Plan", "Auto", ByHand} { // "direct" is a mode that Rogue had once
		decide(t, "mode "+string(mode), Request{Actor: Agent, Mode: mode, Kind: ServiceScan, Gateway: true, Brief: &Brief{Kinds: []Kind{ServiceScan}}}, Refuse)
	}
	decide(t, "actor", Request{Actor: "someone", Mode: PlanMode, Kind: ServiceScan}, Refuse)
	decide(t, "empty", Request{}, Refuse)
	decide(t, "verdict", Request{Actor: Operator, Kind: ServiceScan, Verdict: scope.Refused + 1}, Refuse)
}

func TestGrantsAreNarrow(t *testing.T) {
	grant := Grant{Kind: ServiceScan, Target: "10.0.0.5", Fields: map[string]string{"ports": "1000", "list": "small"}, Limits: map[string]int{"ports": 1000}}
	ok := Request{Actor: Agent, Mode: PlanMode, Kind: ServiceScan, Targets: at("10.0.0.5"),
		Fields: map[string]string{"ports": "500", "list": "small"}, Grants: []Grant{grant}}
	decide(t, "the same thing, smaller", ok, Run)
	for name, change := range map[string]func(*Request){
		"another target":  func(r *Request) { r.Targets = at("10.0.0.6") },
		"a wider target":  func(r *Request) { r.Targets = at("10.0.0.0/24") },
		"two targets":     func(r *Request) { r.Targets = at("10.0.0.5", "10.0.0.6") },
		"no target":       func(r *Request) { r.Targets = nil },
		"another kind":    func(r *Request) { r.Kind = UDPScan },
		"more ports":      func(r *Request) { r.Fields = map[string]string{"ports": "1001", "list": "small"} },
		"odd number":      func(r *Request) { r.Fields = map[string]string{"ports": "-1", "list": "small"} },
		"another list":    func(r *Request) { r.Fields = map[string]string{"ports": "500", "list": "big"} },
		"a new field":     func(r *Request) { r.Fields = map[string]string{"ports": "500", "list": "small", "x": ""} },
		"a missing field": func(r *Request) { r.Fields = map[string]string{"ports": "500"} },
		"unclear":         func(r *Request) { r.Verdict = scope.Unclear },
		"pending":         func(r *Request) { r.Verdict = scope.Pending },
		"intrusive":       func(r *Request) { r.Effects = cmdscan.Exploits },
	} {
		r := ok
		change(&r)
		decide(t, name, r, Ask)
	}
	raw := ok
	raw.Kind = Command
	raw.Grants = []Grant{{Kind: Command, Target: "10.0.0.5", Fields: raw.Fields}}
	decide(t, "a raw command", raw, Ask)
}

func TestDeclinedKindIsRefusedWhateverToolIsPicked(t *testing.T) {
	r := func(k Kind, programs []string, targets ...string) Request {
		return Request{Actor: Agent, Mode: PlanMode, Kind: k, Programs: programs, Targets: at(targets...)}
	}
	one := []Decline{{Kind: ServiceScan, Target: "10.0.0.5"}}
	nmap, curl := []string{"nmap"}, []string{"curl"}
	for _, c := range []struct {
		name     string
		r        Request
		declined []Decline
		want     Answer
	}{
		{"the same", r(ServiceScan, nil, "10.0.0.5"), one, Refuse},
		{"inside a larger scan", r(ServiceScan, nil, "10.0.0.0/24"), one, Refuse},
		{"inside a pattern", r(Command, nmap, "10.0.0.1-9"), one, Refuse},
		{"typed by hand", r(Command, nmap, "10.0.0.5"), one, Refuse},
		{"typed with another scanner", r(Command, []string{"masscan"}, "10.0.0.5"), one, Refuse},
		{"with a harmless program in front", r(Command, []string{"curl", "nmap"}, "10.0.0.5"), one, Refuse},
		{"a program Rogue cannot place", r(Command, []string{"thing"}, "10.0.0.5"), one, Refuse},
		{"no program Rogue can see", r(Command, nil, "10.0.0.5"), one, Refuse},
		{"another host", r(ServiceScan, nil, "10.0.0.6"), one, Ask},
		{"another kind", r(PageCheck, nil, "10.0.0.5"), one, Ask},
		{"another kind by hand", r(Command, curl, "10.0.0.5"), one, Ask},
		{"another scan", r(UDPScan, nil, "10.0.0.5"), one, Ask},
		{"a range was declined", r(ServiceScan, nil, "10.0.0.5"), []Decline{{Kind: ServiceScan, Target: "10.0.0.0/24"}}, Refuse},
		{"a pattern was declined", r(ServiceScan, nil, "10.0.0.5"), []Decline{{Kind: ServiceScan, Target: "10.0.0.1-9"}}, Refuse},
		{"a name was declined", r(PageCheck, nil, "app.test"), []Decline{{Kind: PageCheck, Target: "app.test"}}, Refuse},
		{"a hand-typed scan was declined", r(UDPScan, nil, "10.0.0.5"), []Decline{{Kind: "command:scan", Target: "10.0.0.5"}}, Refuse},
		{"a hand-typed page was declined", r(ServiceScan, nil, "10.0.0.5"), []Decline{{Kind: "command:web", Target: "10.0.0.5"}}, Ask},
		{"an unknown program was declined", r(ServiceScan, nil, "10.0.0.5"), []Decline{{Kind: "command:unknown", Target: "10.0.0.5"}}, Refuse},
	} {
		c.r.Declined = c.declined
		decide(t, c.name, c.r, c.want)
	}
}

func TestDeclinesFrom(t *testing.T) {
	got := DeclinesFrom(Request{Kind: Command, Programs: []string{"nmap", "curl"}, Targets: at("10.0.0.5", "app.test")})
	want := map[Decline]bool{{Kind: "command:scan", Target: "10.0.0.5"}: true, {Kind: "command:web", Target: "10.0.0.5"}: true, {Kind: "command:scan", Target: "app.test"}: true, {Kind: "command:web", Target: "app.test"}: true}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for _, d := range got {
		if !want[d] {
			t.Errorf("unexpected %v", d)
		}
	}
	// Whatever was declined is refused next time, in every kind.
	for _, k := range append(Kinds(), Command) {
		for _, p := range [][]string{nil, {"nmap"}, {"hydra", "x"}} {
			r := Request{Actor: Agent, Mode: PlanMode, Kind: k, Programs: p, Targets: at("10.0.0.1-9", "app.test")}
			r.Declined = DeclinesFrom(r)
			decide(t, string(k), r, Refuse)
		}
	}
}

func TestDeclinedNameAndItsAddress(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.5")}
	resolved := map[string][]netip.Addr{"app.test": addrs, "shop.test": addrs}
	r := Request{Actor: Agent, Mode: PlanMode, Kind: PageCheck, Targets: at("app.test"), Resolved: resolved}
	declined := DeclinesFrom(r)
	for target, want := range map[string]Answer{"app.test": Refuse, "10.0.0.5": Refuse, "shop.test": Ask, "10.0.0.6": Ask} {
		r.Targets, r.Declined = at(target), declined
		decide(t, "name declined, then "+target, r, want)
	}
	r.Targets, r.Declined = at("app.test"), []Decline{{Kind: PageCheck, Target: "10.0.0.5"}}
	decide(t, "address declined, then the name", r, Refuse)
}
