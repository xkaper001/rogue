package casefile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// JobState is where a goal has got to.
type JobState string

// The states of a job.
const (
	JobDraft       JobState = "draft" // its plan is not approved yet
	JobRunning     JobState = "running"
	JobPaused      JobState = "paused"
	JobDone        JobState = "done"
	JobStopped     JobState = "stopped"
	JobInterrupted JobState = "interrupted" // Rogue closed while it ran
)

// Ended reports whether a job cannot go on.
func (s JobState) Ended() bool { return s == JobDone || s == JobStopped }

// Limits is how much a job may use. Zero means no limit of that kind.
type Limits struct {
	Dollars float64       `json:"dollars,omitempty"`
	Tokens  int64         `json:"tokens,omitempty"`
	Steps   int           `json:"steps,omitempty"` // calls to the model
	Time    time.Duration `json:"time,omitempty"`  // without the time it waited for the operator
}

// GoalJob is a goal the agent works on.
type GoalJob struct {
	ID         int64
	Chat       int64
	Goal, Mode string
	State      JobState
	Reason     string // why it stands still, or how it ended
	Limits     Limits
	Used       Limits
	ApprovedBy string
	ApprovedAt time.Time
	Plan       []Step
	Brief      *Brief // of a job that works alone
}

// StepState is where a step of a plan has got to.
type StepState string

// The states of a step.
const (
	StepWaiting     StepState = "waiting"
	StepRunning     StepState = "running"
	StepNeedsYou    StepState = "needs_you"
	StepDone        StepState = "done"
	StepSkipped     StepState = "skipped"
	StepFailed      StepState = "failed"
	StepInterrupted StepState = "interrupted"
)

// Ended reports whether a step is over.
func (s StepState) Ended() bool { return s == StepDone || s == StepSkipped || s == StepFailed }

// Step is one step of a plan.
type Step struct {
	ID        int64
	What, Why string
	After     []int // the numbers of the steps it needs, counted from 1
	State     StepState
	Result    string
	Reason    string  // why it was skipped or failed
	Evidence  []int64 // that its actions made
}

// AddJob starts a goal. Its plan comes later.
func (c *Case) AddJob(ctx context.Context, who string, j GoalJob) (id int64, err error) {
	if who == "agent" || who == "" {
		return 0, errPersonOnly
	}
	if strings.TrimSpace(j.Goal) == "" {
		return 0, errors.New("a goal needs some words")
	}
	limits, err := json.Marshal(j.Limits)
	if err != nil {
		return 0, err
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		brief := "{}"
		if j.Mode == Autonomous {
			if brief, err = tx.approve(who, j.Brief, j.Limits); err != nil {
				return err
			}
		}
		if id, err = tx.insert(`INSERT INTO jobs (chat, goal, mode, limits, brief, state, scope_revision) VALUES (?, ?, ?, ?, ?, 'draft', (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1))`,
			j.Chat, j.Goal, j.Mode, string(limits), brief); err != nil {
			return err
		}
		return tx.Log(who, "goal_added", map[string]any{"job": id, "goal": j.Goal, "limits": j.Limits, "brief": json.RawMessage(brief)})
	})
	return id, err
}

const jobColumns = "id, coalesce(chat, 0), goal, mode, state, reason, limits, used, coalesce(plan_approved_by, ''), coalesce(plan_approved_at, 0), brief"

// Jobs lists the goals, newest first, without their plans.
func (c *Case) Jobs(ctx context.Context) ([]GoalJob, error) {
	return query(ctx, c, "SELECT "+jobColumns+" FROM jobs ORDER BY id DESC", nil, func(scan func(...any) error, j *GoalJob) error {
		var limits, used, brief string
		var at int64
		if err := scan(&j.ID, &j.Chat, &j.Goal, &j.Mode, &j.State, &j.Reason, &limits, &used, &j.ApprovedBy, &at, &brief); err != nil {
			return err
		}
		j.ApprovedAt = when(at)
		if j.Mode == Autonomous {
			j.Brief = &Brief{}
			if err := json.Unmarshal([]byte(brief), j.Brief); err != nil {
				return err
			}
		}
		return errors.Join(json.Unmarshal([]byte(limits), &j.Limits), json.Unmarshal([]byte(used), &j.Used))
	})
}

// Job returns one goal with its plan.
func (c *Case) Job(ctx context.Context, id int64) (GoalJob, error) {
	all, err := c.Jobs(ctx)
	if err != nil {
		return GoalJob{}, err
	}
	i := slices.IndexFunc(all, func(j GoalJob) bool { return j.ID == id })
	if i < 0 {
		return GoalJob{}, fmt.Errorf("there is no goal %d", id)
	}
	all[i].Plan, err = c.plan(ctx, id)
	return all[i], err
}

func (c *Case) plan(ctx context.Context, job int64) ([]Step, error) {
	var needs [][]int64
	steps, err := query(ctx, c, `SELECT s.id, s.what, s.why, s.depends_on, s.state, s.result, s.reason,
		(SELECT json_group_array(e.number) FROM evidence e JOIN actions a ON a.id = e.action WHERE a.plan_step = s.id AND e.deleted_at IS NULL)
		FROM plan_steps s WHERE s.job = ? ORDER BY s.position, s.id`, []any{job}, func(scan func(...any) error, s *Step) error {
		var after, made string
		if err := scan(&s.ID, &s.What, &s.Why, &after, &s.State, &s.Result, &s.Reason, &made); err != nil {
			return err
		}
		var ids []int64
		err := errors.Join(json.Unmarshal([]byte(after), &ids), json.Unmarshal([]byte(made), &s.Evidence))
		needs = append(needs, ids)
		return err
	})
	for i := range steps {
		for _, id := range needs[i] {
			if n := slices.IndexFunc(steps, func(s Step) bool { return s.ID == id }); n >= 0 {
				steps[i].After = append(steps[i].After, n+1)
			}
		}
	}
	return steps, err
}

// MoveJob changes the state of a goal. Only a person can start one, or start it
// again after it stood still.
func (c *Case) MoveJob(ctx context.Context, who string, id int64, state JobState, reason string) error {
	if state == JobRunning && (who == "agent" || who == "") {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		var approved, ended any
		if state.Ended() {
			ended = tx.now.UnixMilli()
		}
		if state == JobRunning {
			approved = tx.now.UnixMilli()
		}
		r, err := tx.exec(`UPDATE jobs SET state = ?1, reason = ?2, started_at = coalesce(started_at, ?3), ended_at = ?4
			WHERE id = ?5 AND state NOT IN ('done', 'stopped') AND (?1 <> 'running' OR plan_approved_at IS NOT NULL)`, state, reason, approved, ended, id)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrWrongState)
		}
		if state != JobRunning { // a step that was cut off is never taken for finished
			to := StepInterrupted
			if state == JobPaused {
				to = StepNeedsYou
			}
			if _, err := tx.exec("UPDATE plan_steps SET state = ? WHERE job = ? AND state = 'running'", to, id); err != nil {
				return err
			}
		}
		return tx.Log(who, "goal_"+string(state), map[string]any{"job": id, "reason": reason})
	})
}

// RaiseLimits lets a job use this much more than it has used until now.
func (c *Case) RaiseLimits(ctx context.Context, who string, id int64, more Limits) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	j, err := c.Job(ctx, id)
	if err != nil {
		return err
	}
	if j.Mode == Autonomous {
		return errors.New("the limits of this job are in its brief. Change the brief")
	}
	l := Limits{Steps: j.Used.Steps + more.Steps, Time: j.Used.Time + more.Time}
	if more.Dollars > 0 {
		l.Dollars = j.Used.Dollars + more.Dollars
	}
	if more.Tokens > 0 {
		l.Tokens = j.Used.Tokens + more.Tokens
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE jobs SET limits = ? WHERE id = ?", string(b), id); err != nil {
			return err
		}
		return tx.Log(who, "goal_limits", map[string]any{"job": id, "limits": l})
	})
}

// UseJob saves how much a job has used.
func (c *Case) UseJob(ctx context.Context, id int64, used Limits) error {
	b, err := json.Marshal(used)
	if err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		_, err := tx.exec("UPDATE jobs SET used = ? WHERE id = ?", string(b), id)
		return err
	})
}

// ErrOldPlan means the plan changed after the operator looked at it.
var ErrOldPlan = errors.New("the plan changed since it was shown. Look at it again")

// ApprovePlan lets the agent start. Seen is the plan the operator looked at.
func (c *Case) ApprovePlan(ctx context.Context, who string, id int64, seen []Step) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	now, err := c.plan(ctx, id)
	if err != nil {
		return err
	}
	if len(now) == 0 {
		return errors.New("there is no plan yet")
	}
	if !slices.EqualFunc(now, seen, func(a, b Step) bool {
		return a.ID == b.ID && a.What == b.What && a.Why == b.Why && slices.Equal(a.After, b.After)
	}) {
		return ErrOldPlan
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE jobs SET plan_approved_by = ?, plan_approved_at = ? WHERE id = ?", who, tx.now.UnixMilli(), id); err != nil {
			return err
		}
		var what []string
		for _, s := range now {
			what = append(what, s.What)
		}
		return tx.Log(who, "plan_approved", map[string]any{"job": id, "plan": what})
	})
}

// SetPlan replaces what is left of a plan. Steps that have started keep their
// words and their place in the list, whatever the new one says.
func (c *Case) SetPlan(ctx context.Context, who string, id int64, steps []Step, reason string) error {
	old, err := c.plan(ctx, id)
	if err != nil {
		return err
	}
	before := map[int64]Step{}
	for _, s := range old {
		before[s.ID] = s
		if s.State != StepWaiting && !slices.ContainsFunc(steps, func(n Step) bool { return n.ID == s.ID }) {
			return fmt.Errorf("%q has already started, so it stays in the plan", s.What)
		}
	}
	for i, s := range steps {
		if strings.TrimSpace(s.What) == "" {
			return fmt.Errorf("step %d needs some words", i+1)
		}
		if o, ok := before[s.ID]; s.ID != 0 && !ok {
			return fmt.Errorf("there is no step %d in this plan", s.ID)
		} else if ok && o.State != StepWaiting && (o.What != s.What || o.Why != s.Why) {
			return fmt.Errorf("%q has already started, so it cannot change", o.What)
		}
		for _, n := range s.After {
			if n < 1 || n > i {
				return fmt.Errorf("step %d can only wait for a step before it", i+1)
			}
		}
	}
	return c.Tx(ctx, func(tx *Tx) error {
		change := func(step any, what string) error {
			_, err := tx.exec("INSERT INTO plan_changes (job, step, change, reason, at) VALUES (?, ?, ?, ?, ?)", id, step, what, reason, tx.now.UnixMilli())
			return err
		}
		for _, o := range old {
			if slices.ContainsFunc(steps, func(n Step) bool { return n.ID == o.ID }) {
				continue
			}
			if err := change(nil, "removed: "+o.What); err != nil {
				return err
			}
			if _, err := tx.exec("DELETE FROM plan_steps WHERE id = ?", o.ID); err != nil {
				return err
			}
		}
		ids := make([]int64, len(steps))
		for i, s := range steps {
			after := []int64{}
			for _, n := range s.After {
				after = append(after, ids[n-1])
			}
			needs, err := json.Marshal(after)
			if err != nil {
				return err
			}
			if ids[i] = s.ID; s.ID == 0 {
				if ids[i], err = tx.insert("INSERT INTO plan_steps (job, position, what, why, depends_on, state) VALUES (?, ?, ?, ?, ?, 'waiting')", id, i, s.What, s.Why, string(needs)); err != nil {
					return err
				}
				if err := change(ids[i], "added: "+s.What); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.exec("UPDATE plan_steps SET position = ?, what = ?, why = ?, depends_on = ? WHERE id = ?", i, s.What, s.Why, string(needs), s.ID); err != nil {
				return err
			}
			if o := before[s.ID]; o.What != s.What || o.Why != s.Why {
				if err := change(s.ID, "changed: "+o.What); err != nil {
					return err
				}
			} else if old[min(i, len(old)-1)].ID != s.ID {
				if err := change(s.ID, "moved: "+s.What); err != nil {
					return err
				}
			}
		}
		return tx.Log(who, "plan_changed", map[string]any{"job": id, "steps": len(steps), "reason": reason})
	})
}

// PlanChange is one change to a plan.
type PlanChange struct {
	Change, Reason string
	At             time.Time
}

// PlanChanges lists how a plan changed, oldest first.
func (c *Case) PlanChanges(ctx context.Context, job int64) ([]PlanChange, error) {
	return query(ctx, c, "SELECT change, reason, at FROM plan_changes WHERE job = ? ORDER BY id", []any{job}, func(scan func(...any) error, p *PlanChange) error {
		var at int64
		err := scan(&p.Change, &p.Reason, &at)
		p.At = when(at)
		return err
	})
}

// MoveStep changes the state of a step. A skipped or failed one needs a reason.
func (c *Case) MoveStep(ctx context.Context, who string, step int64, state StepState, result, reason string) error {
	if (state == StepSkipped || state == StepFailed) && strings.TrimSpace(reason) == "" {
		return errors.New("say why")
	}
	return c.Tx(ctx, func(tx *Tx) error {
		r, err := tx.exec("UPDATE plan_steps SET state = ?, result = ?, reason = ? WHERE id = ? AND state NOT IN ('done', 'skipped', 'failed')", state, result, reason, step)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, errors.New("this step is already over"))
		}
		return tx.Log(who, "step_"+string(state), map[string]any{"step": step, "result": result, "reason": reason})
	})
}

// InterruptJobs marks what was running when Rogue closed. Nothing starts again
// by itself.
func (c *Case) InterruptJobs(ctx context.Context) error {
	jobs, err := c.Jobs(ctx)
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if j.State == JobRunning {
			err = errors.Join(err, c.MoveJob(ctx, "rogue", j.ID, JobInterrupted, "Rogue was closed"))
		}
	}
	return err
}
