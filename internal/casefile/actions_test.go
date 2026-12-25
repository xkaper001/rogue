package casefile

import (
	"errors"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

func scoped(t *testing.T, c *Case, entries ...string) int64 {
	t.Helper()
	r := Revision{Terms: scope.Terms{Permission: scope.OwnLab}}
	for _, s := range entries {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		r.Entries = append(r.Entries, e)
	}
	n, err := c.SaveScope(ctx, "operator", r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func addAction(t *testing.T, c *Case, state State) int64 {
	t.Helper()
	id, err := c.AddAction(ctx, NewAction{
		Actor: "operator", Kind: "command", Command: "nmap 10.0.0.5", ToolsHost: "this computer", Risk: "active",
		State: state, Reason: "because", Targets: []ActionTarget{{"10.0.0.5", "in scope"}}, TimeLimit: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestActionLifecycle(t *testing.T) {
	c := newCase(t)
	rev := scoped(t, c, "10.0.0.0/24")
	id := addAction(t, c, StateQueued)
	a, err := c.Action(ctx, id)
	if err != nil || a.Command != "nmap 10.0.0.5" || a.State != StateQueued || a.ScopeRevision != rev || len(a.Targets) != 1 || a.TimeLimit != time.Minute {
		t.Fatalf("%+v, %v", a, err)
	}
	if err := c.MoveAction(ctx, "operator", id, StateRunning, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.MoveAction(ctx, "operator", id, StateFailed, ""); err == nil {
		t.Error("failed without a reason")
	}
	if err := c.MoveAction(ctx, "operator", id, StateDone, ""); err != nil {
		t.Fatal(err)
	}
	a, _ = c.Action(ctx, id)
	if a.StartedAt.IsZero() || a.EndedAt.IsZero() {
		t.Errorf("times: %+v", a)
	}
	for _, s := range []State{StateRunning, StateQueued, StateDone} {
		if err := c.MoveAction(ctx, "operator", id, s, "x"); !errors.Is(err, ErrWrongState) {
			t.Errorf("a finished action moved to %s: %v", s, err)
		}
	}
	refused := addAction(t, c, StateRefused)
	if err := c.MoveAction(ctx, "operator", refused, StateRunning, ""); !errors.Is(err, ErrWrongState) {
		t.Errorf("a refused action ran: %v", err)
	}
	if got := count(t, c, "SELECT count(*) FROM log WHERE event LIKE 'action%'"); got != 4 {
		t.Errorf("%d log entries, want 4", got)
	}
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
}

func TestCrashMarksActionsInterrupted(t *testing.T) {
	c := newCase(t)
	want := map[int64]State{}
	for from, to := range map[State]State{
		StateQueued: StateInterrupted, StateHeld: StateInterrupted, StateWaiting: StateInterrupted,
		StateProposed: StateProposed, StateRefused: StateRefused,
	} {
		want[addAction(t, c, from)] = to
	}
	running := addAction(t, c, StateQueued)
	if err := c.MoveAction(ctx, "operator", running, StateRunning, ""); err != nil {
		t.Fatal(err)
	}
	want[running] = StateInterrupted
	// On a remote host it may still run.
	remote, err := c.AddAction(ctx, NewAction{Actor: "operator", Kind: "service_scan", Command: "nmap 10.0.0.5", ToolsHost: "cloud-1", Risk: "active",
		State: StateQueued, TimeLimit: time.Minute, Fields: map[string]string{"target": "10.0.0.5"}})
	if err := errors.Join(err, c.MoveAction(ctx, "rogue", remote, StateRunning, "")); err != nil {
		t.Fatal(err)
	}
	want[remote] = StateRunning
	dir := c.Dir()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := c.Running(ctx); err != nil || len(got) != 1 || got[0].ID != remote || got[0].Fields["target"] != "10.0.0.5" {
		t.Errorf("%+v, %v", got, err)
	}
	for id, state := range want {
		if a, err := c.Action(ctx, id); err != nil || a.State != state {
			t.Errorf("action %d: %s, %v; want %s", id, a.State, err, state)
		}
	}
}

func TestAnswers(t *testing.T) {
	c := newCase(t)
	scoped(t, c, "10.0.0.0/24")
	id := addAction(t, c, StateWaiting)
	if err := c.Answer(ctx, "agent", id, true, nil); err == nil {
		t.Error("the agent approved its own action")
	}
	if err := c.Answer(ctx, "operator", id, false, []Decline{{Kind: "udp_scan", Target: "10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if a, _ := c.Action(ctx, id); a.State != StateDeclined {
		t.Errorf("state %s", a.State)
	}
	if err := c.Answer(ctx, "operator", id, true, nil); !errors.Is(err, ErrWrongState) {
		t.Errorf("answered twice: %v", err)
	}
	if d, err := c.Declines(ctx); err != nil || len(d) != 1 || d[0].Kind != "udp_scan" {
		t.Errorf("declines: %v, %v", d, err)
	}
	if err := c.ClearDecline(ctx, "agent", d0(t, c)); err == nil {
		t.Error("the agent cleared a decline")
	}
	if err := c.ClearDecline(ctx, "operator", d0(t, c)); err != nil {
		t.Fatal(err)
	}
	if d, _ := c.Declines(ctx); len(d) != 0 {
		t.Errorf("still declined: %v", d)
	}
	yes := addAction(t, c, StateWaiting)
	if err := c.Answer(ctx, "operator", yes, true, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := c.Action(ctx, yes); a.State != StateQueued {
		t.Errorf("state %s", a.State)
	}
	if got := count(t, c, "SELECT count(*) FROM approvals WHERE command = 'nmap 10.0.0.5'"); got != 2 {
		t.Errorf("%d approvals", got)
	}
}

func d0(t *testing.T, c *Case) Decline {
	t.Helper()
	d, err := c.Declines(ctx)
	if err != nil || len(d) == 0 {
		t.Fatal(d, err)
	}
	return d[0]
}

func TestAlwaysAllowEnds(t *testing.T) {
	c := newCase(t)
	g := Allowance{Kind: "service_scan", Target: "10.0.0.5", Fields: map[string]string{"ports": "1000"}, Limits: map[string]int{"ports": 1000}}
	if err := c.AlwaysAllow(ctx, "operator", g); err == nil {
		t.Error("allowed without a scope")
	}
	scoped(t, c, "10.0.0.0/24")
	if err := c.AlwaysAllow(ctx, "agent", g); err == nil {
		t.Error("the agent allowed itself something")
	}
	if err := c.AlwaysAllow(ctx, "operator", g); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got, err := c.Allowances(ctx, now); err != nil || len(got) != 1 || got[0].Limits["ports"] != 1000 {
		t.Errorf("%v, %v", got, err)
	}
	if got, _ := c.Allowances(ctx, now.Add(24*time.Hour+time.Second)); len(got) != 0 {
		t.Error("it lasted more than a day")
	}
	scoped(t, c, "10.0.0.0/24", "10.0.1.0/24")
	if got, _ := c.Allowances(ctx, now); len(got) != 0 {
		t.Error("it outlived its scope revision")
	}
}
