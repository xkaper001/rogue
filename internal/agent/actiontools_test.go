package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
)

const scanXML = `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port></ports></host><runstats><finished time="2"/></runstats></nmaprun>`

// answer plays the operator for the next card.
func (b *box) answer(do func(Card) error) {
	go func() {
		if err := do(<-b.cards); err != nil {
			b.t.Error(err)
		}
	}()
}

func TestAgentAsksBeforeEachStep(t *testing.T) {
	l := newLab(t)
	l.prints = func(c string) string {
		if strings.Contains(c, "-oX") {
			return scanXML
		}
		return "plain text\npassword: hunter2\n"
	}
	b := l.box()
	scan := `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"see what runs","evidence":["E-001"]}`
	b.answer(func(c Card) error {
		if len(l.ran()) != 0 || c.Why != "see what runs" || c.Risk != action.Active || !strings.HasPrefix(c.Command, "nmap") {
			t.Errorf("%+v, ran %v", c, l.ran())
		}
		return l.Approve(t.Context(), c.ID, "", false)
	})
	b.gives("run_action", scan, "It ended: done", "E-001 says", "10.0.0.5 22/tcp open OpenSSH")
	if len(b.asked) != 0 || b.quoted[0] != 1 || b.action == 0 {
		t.Errorf("asked %v, quoted %v", b.asked, b.quoted)
	}

	// The output of a command is only text, so the operator is asked about it.
	b.answer(func(c Card) error { return l.Approve(t.Context(), c.ID, "", false) })
	b.gives("shell", `{"command":"nmap 10.0.0.5","why":"x"}`, "plain text", "password: [hidden]")
	if len(b.asked) != 1 || b.asked[0].What != "E-002" {
		t.Errorf("%+v", b.asked)
	}
	b.no = true
	b.answer(func(c Card) error { return l.Approve(t.Context(), c.ID, "", false) })
	if got := b.gives("shell", `{"command":"nmap -p 80 10.0.0.5","why":"x"}`, "does not want to share E-003"); strings.Contains(got, "plain text") {
		t.Error(got)
	}

	// The operator's own version.
	b.no = false
	b.answer(func(c Card) error {
		p, err := l.Replace(t.Context(), c.ID, engine.Ask{Kind: action.Command, Command: "nmap -p 443 10.0.0.5"})
		if err == nil && p.Answer != action.Run {
			err = errors.New("it did not run")
		}
		return err
	})
	b.gives("shell", `{"command":"nmap -p 1-1000 10.0.0.5","why":"x"}`, "ran their own version instead: nmap -p 443 10.0.0.5", "plain text")
}

// A no counts for every way of doing the same thing.
func TestANoCannotBeDodged(t *testing.T) {
	l := newLab(t)
	b := l.box()
	b.answer(func(c Card) error { return l.Decline(t.Context(), c.ID) })
	if r := b.use("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"x"}`); !r.Failed || !strings.Contains(r.Text, "said no") {
		t.Errorf("%+v", r)
	}
	for _, in := range []string{`{"command":"nmap 10.0.0.5","why":"x"}`, `{"command":"nmap 10.0.0.0/29","why":"x"}`, `{"command":"masscan 10.0.0.5 -p80","why":"x"}`,
		`{"command":"bash -c 'nmap 10.0.0.5'","why":"x"}`, `{"command":"python3 scan.py 10.0.0.5","why":"x"}`} {
		b.refuses("shell", in)
	}
	b.refuses("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5","ports":"10"},"why":"x"}`)
	if len(l.ran()) != 0 {
		t.Errorf("ran %v", l.ran())
	}
}

func TestExclusionsAndTheAgent(t *testing.T) {
	l := newLab(t)
	b := l.box()
	for _, in := range []string{`{"command":"nmap 10.0.0.10","why":"x"}`, `{"command":"nmap $X 10.0.0.10","why":"x"}`, `{"command":"nmap 192.0.2.1","why":"x"}`} {
		b.refuses("shell", in)
	}
	b.refuses("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.10"},"why":"x"}`)
	b.refuses("run_action", `{"kind":"read_case","why":"x"}`)
	// A scan of the whole range is offered without the excluded part.
	b.answer(func(c Card) error {
		if !strings.Contains(c.Command, "--exclude 10.0.0.10") {
			t.Errorf("%s", c.Command)
		}
		return l.Approve(t.Context(), c.ID, "", false)
	})
	b.gives("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.0/28","ports":"10"},"why":"x"}`, "left out what is excluded")
}

func TestSuggestionsInDirectMode(t *testing.T) {
	l := newLab(t)
	b := l.box()
	b.mode = action.Direct
	b.gives("run_action", `{"kind":"service_scan","target":"10.0.0.5","why":"x"}`, "suggestion")
	if len(l.ran()) != 0 {
		t.Error("it ran")
	}
}

func TestStoppingTheAgentStopsItsStep(t *testing.T) {
	l := newLab(t)
	l.hold = make(chan struct{})
	b := l.box()
	ctx, stop := context.WithCancel(t.Context())
	b.answer(func(c Card) error {
		err := l.Approve(t.Context(), c.ID, "", false)
		for len(l.ran()) == 0 && t.Context().Err() == nil {
			time.Sleep(time.Millisecond)
		}
		stop()
		return err
	})
	if _, err := b.call(ctx, actTools(), Call{Tool: "shell", Input: `{"command":"nmap 10.0.0.5","why":"x"}`}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if a, err := l.Case().Action(t.Context(), 1); err != nil || a.State != casefile.StateCancelled {
		t.Errorf("%+v %v", a, err)
	}
}
