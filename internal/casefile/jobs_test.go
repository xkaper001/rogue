package casefile

import (
	"errors"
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

func TestPlans(t *testing.T) {
	c := newCase(t)
	_, id := newJob(t, c)
	refused(t, "starting without a plan", c.MoveJob(ctx, "operator", id, JobRunning, ""))
	refused(t, "approving nothing", c.ApprovePlan(ctx, "operator", id, nil))
	must(t, c.SetPlan(ctx, "agent", id, []Step{{What: "scan", Why: "to see"}, {What: "look", After: []int{1}}, {What: "sum up", After: []int{1, 2}}}, "first plan"))
	refused(t, "waiting for a later step", c.SetPlan(ctx, "agent", id, []Step{{What: "a", After: []int{2}}, {What: "b"}}, "x"))
	j, err := c.Job(ctx, id)
	must(t, err)
	if len(j.Plan) != 3 || j.Plan[2].After[1] != 2 || j.Plan[0].State != StepWaiting || j.Limits.Dollars != 5 {
		t.Fatalf("%+v", j)
	}
	refused(t, "the agent's own approval", c.ApprovePlan(ctx, "agent", id, j.Plan))
	seen := j.Plan
	must(t, c.SetPlan(ctx, "agent", id, append(append([]Step{}, j.Plan...), Step{What: "delete it all"}), "sneaky"))
	if err := c.ApprovePlan(ctx, "operator", id, seen); !errors.Is(err, ErrOldPlan) {
		t.Errorf("a plan nobody saw was approved: %v", err)
	}
	must(t, c.SetPlan(ctx, "operator", id, seen, "no"), c.ApprovePlan(ctx, "operator", id, seen))
	refused(t, "the agent starting itself", c.MoveJob(ctx, "agent", id, JobRunning, ""))
	must(t, c.MoveJob(ctx, "operator", id, JobRunning, ""), c.MoveStep(ctx, "agent", seen[0].ID, StepRunning, "", ""))
	refused(t, "removing a step that started", c.SetPlan(ctx, "agent", id, seen[1:], "x"))
	changed := append([]Step{}, seen...)
	changed[0].What = "something else"
	refused(t, "changing a step that started", c.SetPlan(ctx, "agent", id, changed, "x"))
	refused(t, "failing without a reason", c.MoveStep(ctx, "agent", seen[0].ID, StepFailed, "", " "))
	must(t, c.InterruptJobs(ctx))
	if j, err = c.Job(ctx, id); err != nil || j.State != JobInterrupted || j.Plan[0].State != StepInterrupted {
		t.Errorf("%+v %v", j, err)
	}
	must(t, c.MoveStep(ctx, "agent", seen[0].ID, StepDone, "found 2", ""))
	refused(t, "opening a finished step", c.MoveStep(ctx, "agent", seen[0].ID, StepRunning, "", ""))
	must(t, c.MoveJob(ctx, "operator", id, JobStopped, "enough"))
	refused(t, "going on after the end", c.MoveJob(ctx, "operator", id, JobRunning, ""))
	if ch, err := c.PlanChanges(ctx, id); err != nil || len(ch) != 5 {
		t.Errorf("%+v %v", ch, err)
	}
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
