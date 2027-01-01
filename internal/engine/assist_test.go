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

// plans starts a goal in Plan and opens its first step.
func (w *world) plans(t *testing.T) (job, step int64) {
	t.Helper()
	job, err := w.c.AddJob(ctx, "operator", casefile.GoalJob{Chat: w.chat(t), Goal: "look", Mode: string(action.PlanMode)})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.c.MoveJob(ctx, "operator", job, casefile.JobRunning, ""); err != nil {
		t.Fatal(err)
	}
	return job, w.step(t, job, 0)
}

// step ends one step and opens the next.
func (w *world) step(t *testing.T, job, before int64) int64 {
	t.Helper()
	if before != 0 {
		if err := w.c.MoveStep(ctx, "agent", before, casefile.StepDone, "x", ""); err != nil {
			t.Fatal(err)
		}
	}
	id, err := w.c.AddStep(ctx, "agent", job, "look", "")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// One yes is for what was shown. Whatever the agent adds to the same step is
// refused, and the next step asks again.
func TestAStepHasOneAction(t *testing.T) {
	w := newWorld(t)
	job, step := w.plans(t)
	in := func(a Ask) Ask { a = agents(a); a.Job, a.Step = job, step; return a }
	scan := in(builtin(action.ServiceScan, "target", "10.0.0.5"))
	p := w.propose(t, scan, action.Ask)
	w.propose(t, in(command("nmap 10.0.0.6")), action.Refuse) // also while the first one waits
	if err := w.ApproveAlways(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	w.ends(t, p.ID, casefile.StateDone)                           // its own check before it runs does not count it twice
	for _, a := range []Ask{in(command("nmap 10.0.0.6")), scan} { // not even one that is always allowed
		if p := w.propose(t, a, action.Refuse); p.Reason != action.OnePerStep {
			t.Error(p.Reason)
		}
	}
	if got := w.run.started(); len(got) != 1 {
		t.Errorf("ran %q", got)
	}
	step = w.step(t, job, step)
	scan.Step = step
	w.ends(t, w.propose(t, scan, action.Run).ID, casefile.StateDone)

	step = w.step(t, job, step)
	no := w.propose(t, in(command("nmap 10.0.0.7")), action.Ask)
	if err := w.Decline(ctx, no.ID); err != nil {
		t.Fatal(err)
	}
	if p := w.propose(t, in(command("nmap 10.0.0.8")), action.Refuse); p.Reason != action.OnePerStep {
		t.Error("something else in place of what was declined:", p.Reason)
	}

	step = w.step(t, job, step)
	mine := w.propose(t, in(command("nmap 10.0.0.8")), action.Ask)
	own, err := w.Replace(ctx, mine.ID, command("nmap -p 22 10.0.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	w.ends(t, own.ID, casefile.StateDone)
	w.propose(t, in(command("nmap 10.0.0.8")), action.Refuse)

	outside := in(command("nmap 10.0.0.9"))
	outside.Step = 0
	if _, err := w.Propose(ctx, outside); err == nil {
		t.Error("an action for a goal belongs to no step")
	}
}
