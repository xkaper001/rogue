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
	JobDraft       JobState = "draft" // the operator has not let it start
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
	ApprovedBy string    // who let it start
	ApprovedAt time.Time // when that was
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
	State     StepState
	Result    string
	Reason    string  // why it was skipped or failed
	Evidence  []int64 // that its actions made
}

// AddJob saves a goal. It starts with MoveJob, and its plan grows from then on.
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
		if j.Mode == Auto {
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
		if j.Mode == Auto {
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
	return query(ctx, c, `SELECT s.id, s.what, s.why, s.state, s.result, s.reason,
		(SELECT json_group_array(e.number) FROM evidence e JOIN actions a ON a.id = e.action WHERE a.plan_step = s.id AND e.deleted_at IS NULL)
		FROM plan_steps s WHERE s.job = ? ORDER BY s.position, s.id`, []any{job}, func(scan func(...any) error, s *Step) error {
		var made string
		if err := scan(&s.ID, &s.What, &s.Why, &s.State, &s.Result, &s.Reason, &made); err != nil {
			return err
		}
		return json.Unmarshal([]byte(made), &s.Evidence)
	})
}

// MoveJob changes the state of a goal. Only the operator can start one, or start
// it again after it stood still. The first time is when they let it work: with a
// goal in Plan, with a brief in Auto. Older versions saved the same moment when
// the operator approved a whole plan, and a goal from then that never was stands
// still until the operator says go on.
func (c *Case) MoveJob(ctx context.Context, who string, id int64, state JobState, reason string) error {
	if state == JobRunning && who != ByOperator {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		var began, ended any
		if state.Ended() {
			ended = tx.now.UnixMilli()
		}
		if state == JobRunning {
			began = tx.now.UnixMilli()
		}
		r, err := tx.exec(`UPDATE jobs SET state = ?1, reason = ?2, started_at = coalesce(started_at, ?3), ended_at = ?4,
			plan_approved_by = iif(?1 = 'running' AND plan_approved_at IS NULL, ?6, plan_approved_by), plan_approved_at = coalesce(plan_approved_at, ?3)
			WHERE id = ?5 AND state NOT IN ('done', 'stopped')`, state, reason, began, ended, id, who)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrWrongState)
		}
		if state == JobRunning {
			if err := tx.reopen(id); err != nil {
				return err
			}
		} else { // a step that was cut off is never taken for finished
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

// reopen goes on with the step that was cut off. What is left of a plan that an
// older version wrote in one piece is closed, because nobody is asked about it as
// a whole any more.
func (t *Tx) reopen(job int64) error {
	open := "(SELECT max(id) FROM plan_steps WHERE job = ?1 AND state IN ('running', 'needs_you', 'interrupted'))"
	r, err := t.exec(`UPDATE plan_steps SET state = 'skipped', reason = iif(state = 'waiting', 'planned earlier. The agent now plans one step at a time', 'it was cut off, and the agent went on without it')
		WHERE job = ?1 AND state NOT IN ('done', 'skipped', 'failed') AND id IS NOT `+open, job)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n > 0 {
		if err := t.Log("rogue", "old_steps_skipped", map[string]any{"job": job, "steps": n}); err != nil {
			return err
		}
	}
	_, err = t.exec("UPDATE plan_steps SET state = 'running' WHERE id = "+open, job)
	return err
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
	if j.Mode == Auto {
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

// AddStep adds the next step to a plan and opens it. There is only one open step
// at a time, so the plan grows with what the last one brought.
func (c *Case) AddStep(ctx context.Context, who string, job int64, what, why string) (id int64, err error) {
	if strings.TrimSpace(what) == "" {
		return 0, errors.New("a step needs some words")
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		var running bool
		var open, steps int
		if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM jobs WHERE id = ?1 AND state = 'running'),
			coalesce(sum(state NOT IN ('done', 'skipped', 'failed')), 0), count(*) FROM plan_steps WHERE job = ?1`, job).Scan(&running, &open, &steps); err != nil {
			return err
		}
		if !running {
			return ErrWrongState
		}
		if open > 0 {
			return errors.New("the step before it is not over")
		}
		if id, err = tx.insert("INSERT INTO plan_steps (job, position, what, why, state) VALUES (?, ?, ?, ?, 'running')", job, steps, what, why); err != nil {
			return err
		}
		return tx.Log(who, "step_added", map[string]any{"job": job, "step": id, "what": what, "why": why})
	})
	return id, err
}

// OwnVersion is why an action of the agent ended when the operator ran something
// else in its place.
const OwnVersion = "the operator ran their own version of it"

// StepUsed reports whether an open step already had an action that reaches a
// target, besides except. One the operator said no to or replaced counts. One
// that was refused, or stopped before it started, does not.
func (c *Case) StepUsed(ctx context.Context, job, step, except int64) (bool, error) {
	var open, used bool
	err := c.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM plan_steps WHERE id = ?1 AND job = ?2 AND state = 'running'),
		EXISTS (SELECT 1 FROM actions WHERE plan_step = ?1 AND id <> ?3 AND actor = 'agent' AND risk <> 'passive'
			AND (started_at IS NOT NULL OR reason = ?4 OR state IN ('waiting_approval', 'queued', 'held', 'running', 'done', 'failed', 'declined')))`,
		step, job, except, OwnVersion).Scan(&open, &used)
	if err == nil && !open {
		err = errors.New("this belongs to no open step of the plan")
	}
	return used, err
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
