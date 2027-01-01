// Package action is the one path every command and network action takes.
package action

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

// Actor says who wants something done. The values match the database.
type Actor string

// The actors.
const (
	Operator Actor = "operator"
	Agent    Actor = "agent"
)

// Mode says how much the agent may do. The values match the database.
type Mode string

// The modes. Plan and Auto keep the values they had under their older names,
// because saved goals and the log hold them, and neither is ever rewritten.
const (
	Learn    Mode = "learn"
	PlanMode Mode = "assist"
	AutoMode Mode = "autonomous"
	// ByHand is for what the operator starts outside Learn. It gives an agent
	// nothing.
	ByHand Mode = ""
)

// Risk says what an action does to a target. The values match the database.
type Risk string

// The levels.
const (
	Passive   Risk = "passive" // sends nothing to a target
	Active    Risk = "active"
	Intrusive Risk = "intrusive" // guesses passwords, attacks or changes data
)

// Answer is what happens to a request.
type Answer string

// The answers.
const (
	Run      Answer = "run"
	Ask      Answer = "ask"
	TypeHost Answer = "type_host" // the operator types the host name to approve it once
	Suggest  Answer = "suggest"   // show the step, and leave it to the person
	Hold     Answer = "hold"      // wait until something is working again
	Skip     Answer = "skip"      // Auto leaves it out and lists it
	Refuse   Answer = "refuse"
)

// Brief is what the operator allowed a job in Auto to do.
type Brief struct {
	Kinds     []Kind // built-in actions
	Commands  bool   // the agent's own commands
	Passwords bool   // off unless the operator turns it on: see PasswordChoice
	Exploits  bool
}

// PasswordChoice is how the brief words Brief.Passwords.
const PasswordChoice = "Password guessing: allowed if the agent finds it useful"

// LockWarning is what the operator says yes to before a command that may try
// many passwords, or one login on many machines.
const LockWarning = "This may lock accounts. Does the client allow it?"

// Request is everything the decision depends on.
type Request struct {
	Actor    Actor
	Mode     Mode
	Kind     Kind
	Programs []string          // for a Command: the programs it starts
	Text     string            // for a Command or a Call: all of it
	Fields   map[string]string // for a built-in action
	Label    Risk              // for a Call: what its tool counts as
	Web      bool              // for a Call: it is a web request
	Covered  bool              // for a Call: the gateway holds what it sends to the scope
	Targets  []scope.Target
	Effects  cmdscan.Effect
	Resolved map[string][]netip.Addr // the addresses of each name in Targets

	Verdict scope.Verdict
	Why     string // the reason for the verdict
	NotNow  error  // why nothing may be sent now: see scope.Terms

	Gateway   bool
	ForClient bool // the scope belongs to a client engagement
	VPNDown   bool // the workspace has a VPN that is not up, and nobody lifted the hold
	Brief     *Brief
	Grants    []Grant // still valid for this workspace and scope revision
	Declined  []Decline
	// SaidNo means the operator declined this very command before, and has not
	// run it themselves since.
	SaidNo bool
	// StepUsed means that this step of the agent's plan already had its action.
	StepUsed bool
	// Interrupted means the same thing was cut off before, for example by a
	// crash. It may have done half its work, so a person decides.
	Interrupted bool
	// Stuck is why an agent may not work alone just now.
	Stuck error
	// Elsewhere is something in a Command that belongs to another machine.
	Elsewhere string
}

// Risk works out the level from what the action does. Only a kind that never
// reaches a target can be passive.
func (r Request) Risk() Risk {
	switch {
	case r.Effects&(cmdscan.GuessesPasswords|cmdscan.Exploits) != 0, r.Kind == Call && r.Label == Intrusive:
		return Intrusive
	case r.Kind == Call && r.Label == Passive && len(r.Targets) == 0:
		return Passive
	case r.Kind == ReadCase && len(r.Targets) == 0:
		return Passive
	}
	return Active
}

// CallsWorkAlone lets Auto reach targets through a server that the gateway
// holds to the scope, which is Burp. It stays off until the test in
// docs/17-burp-test.md has passed. No setting changes it.
const CallsWorkAlone = false

// OnePerStep is why a second action in one step of Plan is refused. The operator
// said yes to what they were shown, and to nothing after it.
const OnePerStep = "a step has one action that reaches a target: plan it as the next step"

// Decision is an answer and the reason for it.
type Decision struct {
	Answer Answer
	Reason string
	// Confirm is a question that needs its own yes, besides anything else the
	// answer asks for.
	Confirm string
}

// Decide applies the rules in docs/02-safety.md. The order matters: what stops
// everyone comes first, and permission to run comes last.
func Decide(r Request) Decision {
	say := func(a Answer, format string, args ...any) Decision {
		return Decision{Answer: a, Reason: fmt.Sprintf(format, args...)}
	}
	why := func(fallback string) string {
		if r.Why != "" {
			return r.Why
		}
		return fallback
	}
	if r.Actor != Operator && r.Actor != Agent {
		return say(Refuse, "Rogue does not know who is asking")
	}
	if r.Actor == Agent && !slices.Contains([]Mode{Learn, PlanMode, AutoMode}, r.Mode) {
		return say(Refuse, "Rogue does not know the mode %q", r.Mode)
	}
	risk := r.Risk()
	if risk == Passive {
		return Decision{Answer: Run}
	}
	if r.Verdict < scope.InScope || r.Verdict >= scope.Refused {
		return say(Refuse, "%s", why("this is excluded from the scope"))
	}
	if r.NotNow != nil {
		return say(Refuse, "%v", r.NotNow)
	}
	if r.Actor == Agent {
		if r.Verdict == scope.NotApproved {
			return say(Refuse, "%s", why("this is not in the scope"))
		}
		if r.SaidNo {
			return say(Refuse, "the operator said no to this command")
		}
		if d, ok := r.declined(); ok {
			return say(Refuse, "the operator declined this kind of action on %s", d.Target)
		}
	}
	if r.VPNDown {
		return say(Hold, "the VPN is not up")
	}
	if r.Actor == Operator {
		d := say(TypeHost, "%s", why("this is not in the scope"))
		switch r.Verdict {
		case scope.InScope:
			d = Decision{Answer: Run}
		case scope.NotApproved, scope.Pending:
			if r.Mode == Learn { // a beginner never leaves the scope, not even once
				d = say(Refuse, "%s", why("this is not in the scope"))
			}
		case scope.Unclear:
			d = say(Ask, "%s", why("Rogue cannot tell what this would reach"))
		}
		if r.Effects&cmdscan.ManyPasswords != 0 {
			d.Confirm = LockWarning
			if d.Answer == Run {
				d.Answer, d.Reason = Ask, "it may lock accounts"
			}
		}
		return d
	}
	switch r.Mode {
	case Learn:
		if r.ForClient {
			return say(Refuse, "Learn mode only explains on client work. Practise on your own lab or a training platform")
		}
	case PlanMode:
		if r.StepUsed {
			return say(Refuse, OnePerStep)
		}
		if r.grantable() && !r.Interrupted && slices.ContainsFunc(r.Grants, r.granted) {
			return Decision{Answer: Run}
		}
		d := say(Ask, "%s", why("the operator approves each step that reaches a target"))
		if r.Interrupted {
			d.Reason = "the same step was cut off before, and it may have done part of its work"
		}
		if r.Effects&cmdscan.ManyPasswords != 0 {
			d.Confirm = LockWarning
		}
		return d
	case AutoMode:
		return r.unattended()
	}
	return say(Suggest, "in this mode the person starts each step")
}

func (r Request) unattended() Decision {
	hold := func(reason string) Decision { return Decision{Answer: Hold, Reason: reason} }
	skip := func(reason string) Decision { return Decision{Answer: Skip, Reason: reason} }
	switch b := r.Brief; {
	case !r.Gateway:
		return hold("Auto works only while the network gateway is on")
	case r.Stuck != nil:
		return hold(r.Stuck.Error())
	case b == nil:
		return hold("the operator has not approved a brief")
	case r.Kind == Call && !r.Covered:
		return skip("this server is outside the network gateway, so it reaches targets only in Plan")
	case r.Kind == Call && !CallsWorkAlone:
		return skip("Burp has not passed its test for work that nobody watches, so it reaches targets only in Plan")
	case r.Verdict != scope.InScope:
		if r.Why != "" {
			return skip(r.Why)
		}
		return skip("nobody is here to decide whether this is in scope")
	case r.Interrupted:
		return skip("the same step was cut off before, and it may have done part of its work")
	case r.Elsewhere != "":
		return skip(r.Elsewhere + " belongs to another machine than the one this reaches")
	case r.Effects&cmdscan.ChangesThings != 0:
		return skip("this web address looks as if it changes something")
	case r.Effects&cmdscan.GuessesPasswords != 0 && !b.Passwords:
		return skip("the brief does not allow password guessing")
	case r.Effects&cmdscan.Exploits != 0 && !b.Exploits:
		return skip("the brief does not allow attacks or changing data")
	case (r.Kind == Command || r.Kind == Call) && !b.Commands:
		return skip("the brief does not allow the agent's own commands")
	case r.Kind != Command && r.Kind != Call && !slices.Contains(b.Kinds, r.Kind):
		return skip("the brief does not include this kind of action")
	}
	return Decision{Answer: Run}
}

// Grant is one "always allow": one built-in action, on one target, within set
// limits. Whoever loads grants leaves out those that have ended or that belong
// to another scope revision.
type Grant struct {
	Kind   Kind
	Target string
	Fields map[string]string
	Limits map[string]int // the most a number field may be
}

// grantable reports whether "always allow" can cover a request at all.
func (r Request) grantable() bool {
	return r.Actor == Agent && r.Mode == PlanMode && r.Kind.BuiltIn() && r.Risk() == Active && r.Verdict == scope.InScope && len(r.Targets) == 1
}

// Allowance is the "always allow" for a request, with the number fields up to
// what they are now. There is none for a command, or for anything intrusive or
// outside the scope.
func (r Request) Allowance(limits map[string]int) (Grant, bool) {
	if !r.grantable() {
		return Grant{}, false
	}
	return Grant{Kind: r.Kind, Target: r.Targets[0].String(), Fields: maps.Clone(r.Fields), Limits: maps.Clone(limits)}, true
}

func (r Request) granted(g Grant) bool {
	if r.Kind != g.Kind || !r.Kind.BuiltIn() || len(r.Targets) != 1 || r.Targets[0].String() != g.Target || len(r.Fields) != len(g.Fields) {
		return false
	}
	for name, value := range r.Fields {
		allowed, ok := g.Fields[name]
		if !ok {
			return false
		}
		if most, isNumber := g.Limits[name]; isNumber {
			if n, err := strconv.Atoi(value); err != nil || n < 0 || n > most {
				return false
			}
		} else if value != allowed {
			return false
		}
	}
	return true
}

// Decline is a kind of action the operator said no to, on one target.
type Decline struct {
	Kind   Kind
	Target string
	// Via is set when Target is an address of a declined name. It then stops
	// the same work aimed at the address, but not at other names that share it.
	Via string
}

// DeclinesFrom lists what to remember when the operator declines a request. A
// command Rogue found no target in leaves nothing to remember.
func DeclinesFrom(r Request) []Decline {
	var out []Decline
	for _, k := range r.kinds() {
		for _, t := range r.Targets {
			for _, d := range r.targetDeclines(k, t) {
				if !slices.Contains(out, d) {
					out = append(out, d)
				}
			}
		}
	}
	return out
}

func (r Request) targetDeclines(k Kind, t scope.Target) []Decline {
	var out []Decline
	if t.Host != "" {
		out = append(out, Decline{Kind: k, Target: t.Host})
		for _, a := range r.Resolved[t.Host] {
			out = append(out, Decline{Kind: k, Target: a.String(), Via: t.Host})
		}
	}
	if t.Addrs != nil {
		out = append(out, Decline{Kind: k, Target: t.Addrs.String()})
	}
	return out
}

func (r Request) declined() (Decline, bool) {
	if all := r.DeclinedBefore(); len(all) > 0 {
		return all[0], true
	}
	return Decline{}, false
}

// DeclinedBefore lists the declines that cover this request.
func (r Request) DeclinedBefore() []Decline {
	var out []Decline
	for _, d := range r.Declined {
		sameKind := slices.ContainsFunc(r.kinds(), func(k Kind) bool { return sameKind(k, d.Kind) })
		if !sameKind {
			continue
		}
		// Rogue cannot say what an unclear command or call reaches, such as a script
		// inside it. Then naming the target is enough.
		hinted := (r.Kind == Command || r.Kind == Call) && r.Verdict == scope.Unclear && scope.Mentions(r.Text, d.Target)
		if hinted || slices.ContainsFunc(r.Targets, func(t scope.Target) bool { return d.covers(t, r.Resolved[t.Host]) }) {
			out = append(out, d)
		}
	}
	return out
}

// covers reports whether t reaches any part of what was declined.
func (d Decline) covers(t scope.Target, resolved []netip.Addr) bool {
	if t.Host != "" && t.Host == d.Target {
		return true
	}
	r, ok := scope.Bounds(d.Target)
	if !ok {
		return false
	}
	if t.Addrs != nil && t.Addrs.Overlaps(r) {
		return true
	}
	return d.Via == "" && slices.ContainsFunc(resolved, r.Contains)
}
