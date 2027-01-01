package engine

import (
	"errors"
	"testing"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

func agents(a Ask) Ask { a.Actor, a.Mode = action.Agent, action.PlanMode; return a }

func TestAlwaysAllow(t *testing.T) {
	w := newWorld(t)
	scan := agents(builtin(action.ServiceScan, "target", "10.0.0.5"))
	p := w.propose(t, scan, action.Ask)
	if !p.Always {
		t.Fatal("always allow is not offered")
	}
	if err := w.ApproveAlways(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateDone)
	w.ends(t, w.propose(t, scan, action.Run).ID, casefile.StateDone)
	w.propose(t, agents(builtin(action.ServiceScan, "target", "10.0.0.6")), action.Ask)

	c := w.propose(t, agents(command("nmap 10.0.0.5")), action.Ask)
	if c.Always || !errors.Is(w.ApproveAlways(ctx, c.ID), casefile.ErrWrongState) {
		t.Error("a command can always be allowed")
	}
	if err := w.c.ClearAllowances(ctx, "agent"); err == nil {
		t.Error("the agent changed what is allowed")
	}
	if err := w.c.ClearAllowances(ctx, "operator"); err != nil {
		t.Fatal(err)
	}
	w.propose(t, scan, action.Ask)
	w.propose(t, scan, action.Ask)
	w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/24") // another revision
	w.propose(t, scan, action.Ask)
}

// A no holds for the same words even where Rogue finds no target in them.
func TestNoToACommand(t *testing.T) {
	w := newWorld(t)
	ask := agents(command("curl $X"))
	p := w.propose(t, ask, action.Ask)
	if err := w.Decline(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.propose(t, ask, action.Refuse)
	own := w.propose(t, command("curl $X"), action.Ask) // the operator changed their mind
	if err := w.Cancel(ctx, own.ID); err != nil {
		t.Fatal(err)
	}
	w.propose(t, ask, action.Ask)
}

func TestInterruptedStepIsAskedAbout(t *testing.T) {
	w := newWorld(t)
	scan := agents(builtin(action.ServiceScan, "target", "10.0.0.5"))
	p := w.propose(t, scan, action.Ask)
	if err := w.ApproveAlways(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateDone)
	id, err := w.c.AddAction(ctx, casefile.NewAction{Actor: "agent", Kind: string(action.ServiceScan), Command: p.Command, ToolsHost: "x", Risk: "active", State: casefile.StateQueued})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.c.MoveAction(ctx, "rogue", id, casefile.StateRunning, ""); err != nil {
		t.Fatal(err)
	}
	if err := w.c.MoveAction(ctx, "rogue", id, casefile.StateInterrupted, "Rogue was closed"); err != nil {
		t.Fatal(err)
	}
	again := w.propose(t, scan, action.Ask)
	if err := w.Approve(ctx, again.ID, "", false); err != nil {
		t.Fatal(err)
	}
	w.ends(t, again.ID, casefile.StateDone)
	w.propose(t, scan, action.Run)
}

func TestOperatorsOwnVersion(t *testing.T) {
	w := newWorld(t)
	p := w.propose(t, agents(builtin(action.ServiceScan, "target", "10.0.0.5")), action.Ask)
	if _, err := w.Replace(ctx, p.ID, command("nmap 10.0.0.10")); err != nil {
		t.Fatal(err)
	}
	if w.Replaced(p.ID) != 0 || len(w.Working()) != 1 {
		t.Error("a refused version ended the agent's step")
	}
	own, err := w.Replace(ctx, p.ID, command("nmap -p 22 10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateCancelled)
	if a := w.ends(t, own.ID, casefile.StateDone); w.Replaced(p.ID) != own.ID || a.Actor != "operator" {
		t.Errorf("%+v", a)
	}
	if _, err := w.Replace(ctx, p.ID, command("nmap 10.0.0.5")); !errors.Is(err, casefile.ErrWrongState) {
		t.Error(err)
	}
}
