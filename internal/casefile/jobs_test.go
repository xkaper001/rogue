package casefile

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/scope"
)

func newJob(t *testing.T, c *Case) (Chat, int64) {
	t.Helper()
	if _, err := c.SaveScope(ctx, "operator", Revision{Terms: scope.Terms{Permission: scope.OwnLab}}); err != nil {
		t.Fatal(err)
	}
	ch, err := c.OpenChat(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.AddJob(ctx, "operator", GoalJob{Chat: ch.ID, Goal: "look at the web servers", Mode: "assist", Limits: Limits{Dollars: 5}})
	if err != nil {
		t.Fatal(err)
	}
	return ch, id
}

func must(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s was allowed", what)
	}
}

func jobNow(t *testing.T, c *Case, id int64) GoalJob {
	t.Helper()
	j, err := c.Job(ctx, id)
	must(t, err)
	return j
}

// A plan grows by one step at a time, and only while the operator lets it.
func TestPlans(t *testing.T) {
	c := newCase(t)
	_, id := newJob(t, c)
	_, err := c.AddStep(ctx, "agent", id, "scan", "to see")
	refused(t, "a step before the operator let it start", err)
	refused(t, "the agent starting itself", c.MoveJob(ctx, "agent", id, JobRunning, ""))
	refused(t, "nobody starting it", c.MoveJob(ctx, "", id, JobRunning, ""))
	refused(t, "Rogue starting it", c.MoveJob(ctx, "rogue", id, JobRunning, ""))
	if j := jobNow(t, c, id); j.State != JobDraft || !j.ApprovedAt.IsZero() {
		t.Errorf("%+v", j)
	}
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""))
	began := jobNow(t, c, id)
	if began.ApprovedBy != "operator" || began.ApprovedAt.IsZero() || len(began.Plan) != 0 || began.Limits.Dollars != 5 {
		t.Errorf("%+v", began)
	}
	_, err = c.AddStep(ctx, "agent", id, "  ", "x")
	refused(t, "a step without words", err)
	first, err := c.AddStep(ctx, "agent", id, "scan", "to see")
	must(t, err)
	_, err = c.AddStep(ctx, "agent", id, "look", "")
	refused(t, "a step next to an open one", err)
	refused(t, "failing without a reason", c.MoveStep(ctx, "agent", first, StepFailed, "", " "))
	must(t, c.InterruptJobs(ctx))
	if j := jobNow(t, c, id); j.State != JobInterrupted || j.Plan[0].State != StepInterrupted {
		t.Errorf("%+v", j)
	}
	_, err = c.AddStep(ctx, "agent", id, "look", "")
	refused(t, "a step while the goal stands still", err)
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""))
	if j := jobNow(t, c, id); j.Plan[0].State != StepRunning || j.ApprovedAt != began.ApprovedAt {
		t.Errorf("%+v", j)
	}
	must(t, c.MoveStep(ctx, "agent", first, StepDone, "found 2", ""))
	refused(t, "opening a finished step", c.MoveStep(ctx, "agent", first, StepRunning, "", ""))
	_, err = c.AddStep(ctx, "agent", id, "look", "")
	must(t, err)
	if j := jobNow(t, c, id); len(j.Plan) != 2 || j.Plan[0].Result != "found 2" || j.Plan[1].What != "look" || j.Plan[1].State != StepRunning {
		t.Errorf("%+v", j)
	}
	must(t, c.MoveJob(ctx, "operator", id, JobStopped, "enough"))
	refused(t, "going on after the end", c.MoveJob(ctx, "operator", id, JobRunning, ""))
	if n := count(t, c, "SELECT count(*) FROM log WHERE event = 'plan_approved'"); n != 0 {
		t.Error("the log says that somebody approved a plan")
	}
	_, err = c.VerifyLog(ctx)
	must(t, err)
}

// oldGoal is a goal as the version with four modes saved it: a whole plan, which
// the operator approved or not.
func oldGoal(t *testing.T, c *Case, state JobState, approved any, steps ...StepState) int64 {
	t.Helper()
	_, id := newJob(t, c)
	must(t, c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE jobs SET state = ?, plan_approved_at = ?, plan_approved_by = iif(? IS NULL, NULL, 'operator') WHERE id = ?", state, approved, approved, id); err != nil {
			return err
		}
		before := "[]"
		for i, s := range steps {
			n, err := tx.insert("INSERT INTO plan_steps (job, position, what, why, depends_on, state) VALUES (?, ?, ?, 'x', ?, ?)", id, i, "old step "+string(rune('a'+i)), before, s)
			if err != nil {
				return err
			}
			before = "[" + strconv.FormatInt(n, 10) + "]"
			if _, err := tx.exec("INSERT INTO plan_changes (job, step, change, reason, at) VALUES (?, ?, 'added', 'x', 1)", id, n); err != nil {
				return err
			}
		}
		return tx.Log("agent", "plan_changed", map[string]any{"job": id, "steps": len(steps), "reason": "the agent's plan"})
	}))
	return id
}

func TestOldPlansGoOnOneStepAtATime(t *testing.T) {
	c := newCase(t)
	id := oldGoal(t, c, JobInterrupted, 1000, StepDone, StepInterrupted, StepInterrupted, StepWaiting, StepWaiting)
	must(t, c.InterruptJobs(ctx))
	if j := jobNow(t, c, id); j.State != JobInterrupted || j.Plan[3].State != StepWaiting {
		t.Errorf("it changed by itself: %+v", j)
	}
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""))
	j := jobNow(t, c, id)
	for i, want := range []StepState{StepDone, StepSkipped, StepRunning, StepSkipped, StepSkipped} {
		if s := j.Plan[i]; s.State != want || s.State == StepSkipped && s.Reason == "" {
			t.Errorf("step %d: %+v", i+1, s)
		}
	}
	if j.ApprovedAt.UnixMilli() != 1000 {
		t.Errorf("when it was approved changed to %s", j.ApprovedAt)
	}
	_, err := c.VerifyLog(ctx)
	must(t, err)
}

func TestAnOldPlanNobodyApprovedStandsStill(t *testing.T) {
	c := newCase(t)
	id := oldGoal(t, c, JobDraft, nil, StepWaiting, StepWaiting)
	must(t, c.InterruptJobs(ctx))
	refused(t, "the agent going on", c.MoveJob(ctx, "agent", id, JobRunning, ""))
	if j := jobNow(t, c, id); j.State != JobDraft || !j.ApprovedAt.IsZero() {
		t.Fatalf("%+v", j)
	}
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""))
	if j := jobNow(t, c, id); j.State != JobRunning || j.ApprovedAt.IsZero() || j.Plan[0].State != StepSkipped || j.Plan[1].State != StepSkipped {
		t.Errorf("%+v", j)
	}
}

// What makes a step's one action, and what does not.
func TestStepsHoldOneAction(t *testing.T) {
	c := newCase(t)
	_, id := newJob(t, c)
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""))
	step := int64(0)
	next := func() {
		t.Helper()
		if step != 0 {
			must(t, c.MoveStep(ctx, "agent", step, StepDone, "x", ""))
		}
		var err error
		step, err = c.AddStep(ctx, "agent", id, "look", "")
		must(t, err)
	}
	add := func(state State, risk string) int64 {
		t.Helper()
		n, err := c.AddAction(ctx, NewAction{Actor: "agent", Kind: "service_scan", Command: "nmap", ToolsHost: ThisComputer, Risk: risk, State: state, Reason: "x", Job: id, Step: step})
		must(t, err)
		return n
	}
	used := func(what string, except int64, want bool) {
		t.Helper()
		if got, err := c.StepUsed(ctx, id, step, except); err != nil || got != want {
			t.Errorf("%s: %v, %v", what, got, err)
		}
	}
	next()
	used("a new step", 0, false)
	add(StateRefused, "active")
	used("a refused action", 0, false)
	add(StateQueued, "passive")
	used("one that only reads", 0, false)
	n := add(StateWaiting, "active")
	used("the action itself", n, false)
	used("another one while it waits", 0, true)
	must(t, c.MoveAction(ctx, "operator", n, StateCancelled, "you paused it"))
	used("one that never started", 0, false)
	n = add(StateWaiting, "active")
	must(t, c.MoveAction(ctx, "operator", n, StateCancelled, OwnVersion))
	used("the operator's own version", 0, true)
	next()
	used("the next step", 0, false)
	n = add(StateWaiting, "intrusive")
	must(t, c.Answer(ctx, "operator", n, false, nil))
	used("a no", 0, true)
	next()
	n = add(StateQueued, "active")
	must(t, c.MoveAction(ctx, "rogue", n, StateRunning, ""), c.MoveAction(ctx, "rogue", n, StateInterrupted, "Rogue was closed"))
	used("one that was cut off", 0, true)
	must(t, c.MoveStep(ctx, "agent", step, StepDone, "x", ""))
	_, err := c.StepUsed(ctx, id, step, 0)
	refused(t, "an action for a step that is over", err)
	_, err = c.StepUsed(ctx, id, 0, 0)
	refused(t, "an action for no step", err)
}

func TestChats(t *testing.T) {
	c := newCase(t)
	ch, id := newJob(t, c)
	if again, err := c.OpenChat(ctx, " "); err != nil || again != ch {
		t.Errorf("%+v %v", again, err)
	}
	if list, err := c.Chats(ctx); err != nil || len(list) != 0 {
		t.Errorf("%+v %v", list, err)
	}
	ev, err := c.AddEvidence(ctx, "operator", NewEvidence{Kind: Import}, "x.txt", strings.Repeat("a", 64), 1)
	must(t, err)
	turn := Turn{Role: ByAgent, Text: "hello", Job: id, Calls: []ToolCall{{Name: "a", Tool: "read", Input: "{}"}, {Name: "b", Tool: "ls", Input: "{}"}}}
	must(t, c.AddTurn(ctx, ch.ID, &Turn{Role: ByOperator, Text: "hi"}), c.AddTurn(ctx, ch.ID, &turn))
	turn.Calls[0].Result, turn.Calls[0].State, turn.Calls[0].Evidence = "secret", CallDone, []int64{ev.Number}
	must(t, c.EndCall(ctx, turn.Calls[0]))
	got, err := c.Turns(ctx, ch.ID)
	must(t, err)
	if len(got) != 2 || len(got[1].Calls) != 2 || got[1].Calls[0].Result != "secret" || got[1].Calls[0].Evidence[0] != 1 || got[1].Calls[1].State != CallOpen || got[1].Job != id {
		t.Fatalf("%+v", got)
	}

	must(t, c.AddUsage(ctx, ch.ID, id, "x", "m", 10, 5, 0.5), c.AddUsage(ctx, ch.ID, 0, "x", "m", 1, 1, 0.25))
	if u, err := c.ChatUsage(ctx, ch.ID); err != nil || u != (Usage{0.75, 17}) {
		t.Errorf("%+v %v", u, err)
	}
	refused(t, "sharing by the agent", c.AnswerShare(ctx, "agent", ch.ID, "E-001", 3, true, true))
	must(t, c.AnswerShare(ctx, "operator", ch.ID, "E-001", 3, true, false))
	if yes, err := c.Shared(ctx, ch.ID, "E-001"); yes || err != nil {
		t.Error("once became always", err)
	}
	must(t, c.AnswerShare(ctx, "operator", ch.ID, "E-001", 3, true, true))
	if yes, err := c.Shared(ctx, ch.ID, "E-001"); !yes || err != nil {
		t.Error(err)
	}
	refused(t, "deleting by the agent", c.DeleteChat(ctx, "agent", ch.ID))
	must(t, c.DeleteChat(ctx, "operator", ch.ID))
	if n := count(t, c, "SELECT (SELECT count(*) FROM chat_turns) + (SELECT count(*) FROM tool_calls) + (SELECT count(*) FROM tool_call_evidence) + (SELECT count(*) FROM chat_shared)"); n != 0 {
		t.Errorf("%d rows are left", n)
	}
}
