package casefile

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

func TestBrief(t *testing.T) {
	c := newCase(t)
	ch, _ := newJob(t, c)
	no, err := scope.ParseEntry("!10.0.0.10")
	must(t, err)
	number, err := c.SaveScope(ctx, "operator", Revision{Terms: scope.Terms{Permission: scope.OwnLab}, Entries: []scope.Entry{no}})
	must(t, err)
	b := Brief{Revision: number, Kinds: []string{"service_scan"}, Rate: 100}
	l := Limits{Time: time.Hour, Dollars: 5}
	add := func(who string, b *Brief, l Limits) (int64, error) {
		return c.AddJob(ctx, who, GoalJob{Chat: ch.ID, Goal: "look", Mode: Autonomous, Brief: b, Limits: l})
	}
	for what, err := range map[string]error{
		"the agent":            second(add("agent", &b, l)),
		"no brief":             second(add("operator", nil, l)),
		"no time":              second(add("operator", &b, Limits{Dollars: 5})),
		"no limit for the AI":  second(add("operator", &b, Limits{Time: time.Hour})),
		"another scope":        second(add("operator", &Brief{Revision: number - 1}, l)),
		"passwords, no answer": second(add("operator", &Brief{Revision: number, Passwords: true}, l)),
	} {
		refused(t, what, err)
	}
	id, err := add("operator", &b, l)
	must(t, err)
	j, err := c.Job(ctx, id)
	must(t, err)
	if j.Brief == nil || !slices.Equal(j.Brief.Excluded, []string{"10.0.0.10"}) || j.Brief.ApprovedBy != "operator" || j.Brief.ApprovedAt.IsZero() || j.Brief.Kinds[0] != "service_scan" {
		t.Fatalf("%+v", j.Brief)
	}
	if _, _, err := c.BriefInForce(ctx, id); !errors.Is(err, ErrNoBrief) {
		t.Errorf("a draft has a brief in force: %v", err)
	}
	must(t, c.SetPlan(ctx, "agent", id, []Step{{What: "scan"}}, "x"))
	j, err = c.Job(ctx, id)
	must(t, err)
	must(t, c.ApprovePlan(ctx, "operator", id, j.Plan), c.MoveJob(ctx, "operator", id, JobRunning, ""), c.UseJob(ctx, id, Limits{Time: time.Minute}))
	if _, left, err := c.BriefInForce(ctx, id); err != nil || left != 59*time.Minute {
		t.Errorf("%s, %v", left, err)
	}
	refused(t, "more without a new brief", c.RaiseLimits(ctx, "operator", id, l))
	refused(t, "changing it while it runs", c.ChangeBrief(ctx, "operator", id, b, l))
	must(t, c.MoveJob(ctx, "rogue", id, JobPaused, "x"))
	refused(t, "the agent changing it", c.ChangeBrief(ctx, "agent", id, b, l))
	b.Exploits = true
	must(t, c.ChangeBrief(ctx, "operator", id, b, Limits{Time: 2 * time.Hour, Dollars: 5}))
	if j, err = c.Job(ctx, id); err != nil || !j.Brief.Exploits || j.Limits.Time != 2*time.Hour {
		t.Errorf("%+v, %v", j, err)
	}
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
}

func second(_ int64, err error) error { return err }
