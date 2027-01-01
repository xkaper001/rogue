package casefile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// Brief is what the operator allowed a job to do while nobody watches. The time
// and money are in the job's Limits.
type Brief struct {
	Revision   int64     `json:"revision"` // of the scope it was approved for
	Excluded   []string  `json:"excluded,omitempty"`
	Rate       int       `json:"rate"` // packets a second to each target
	Kinds      []string  `json:"kinds,omitempty"`
	Commands   bool      `json:"commands,omitempty"` // the agent's own
	Passwords  bool      `json:"passwords,omitempty"`
	MayLock    bool      `json:"may_lock,omitempty"` // the client allows locked accounts
	Exploits   bool      `json:"exploits,omitempty"`
	Evidence   bool      `json:"evidence,omitempty"` // read what this job makes without asking
	ApprovedBy string    `json:"approved_by"`
	ApprovedAt time.Time `json:"approved_at"`
}

// Auto is the mode of a job that works alone. It is saved under the name this
// mode had when the first cases were written.
const Auto = "autonomous"

// ErrScopeMoved means the scope is not the one a brief was approved for.
var ErrScopeMoved = errors.New("the scope changed since the brief was approved. Look at the brief again")

// approve checks a brief and signs it.
func (t *Tx) approve(who string, b *Brief, l Limits) (string, error) {
	switch {
	case who == "agent" || who == "":
		return "", errPersonOnly
	case b == nil:
		return "", errors.New("work without the operator needs a brief")
	case l.Time <= 0:
		return "", errors.New("the brief needs a time limit")
	case l.Dollars <= 0 && l.Tokens <= 0:
		return "", errors.New("the brief needs a limit for the AI")
	case b.Passwords && !b.MayLock:
		return "", errors.New("password guessing may lock accounts, so the client has to allow that first")
	}
	var id, now int64
	if err := t.tx.QueryRowContext(t.ctx, "SELECT id, number FROM scope_revisions ORDER BY number DESC LIMIT 1").Scan(&id, &now); err != nil {
		return "", err
	}
	if b.Revision != now {
		return "", ErrScopeMoved
	}
	signed := *b
	signed.ApprovedBy, signed.ApprovedAt = who, t.now.UTC()
	rows, err := t.tx.QueryContext(t.ctx, "SELECT g.value FROM scope_entries e JOIN targets g ON g.id = e.target WHERE e.revision = ? AND e.rule = ? ORDER BY e.id", id, scope.Exclude)
	if err != nil {
		return "", err
	}
	signed.Excluded = nil
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return "", errors.Join(err, rows.Close())
		}
		signed.Excluded = append(signed.Excluded, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return "", err
	}
	out, err := json.Marshal(signed)
	return string(out), err
}

// ChangeBrief gives a job that stands still another brief, or the same one for a
// scope that changed. Only a person can.
func (c *Case) ChangeBrief(ctx context.Context, who string, id int64, b Brief, l Limits) error {
	limits, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		text, err := tx.approve(who, &b, l)
		if err != nil {
			return err
		}
		r, err := tx.exec(`UPDATE jobs SET brief = ?, limits = ?, scope_revision = (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1)
			WHERE id = ? AND mode = 'autonomous' AND state NOT IN ('running', 'done', 'stopped')`, text, string(limits), id)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, ErrWrongState)
		}
		return tx.Log(who, "brief_approved", map[string]any{"job": id, "brief": json.RawMessage(text), "limits": l})
	})
}

// BriefInForce is the brief of a job that may work alone now, with the time it
// has left. The error says what is missing.
func (c *Case) BriefInForce(ctx context.Context, job int64) (Brief, time.Duration, error) {
	list, err := c.Jobs(ctx)
	if err != nil {
		return Brief{}, 0, err
	}
	i := slices.IndexFunc(list, func(j GoalJob) bool { return j.ID == job })
	if i < 0 || list[i].Mode != Auto || list[i].Brief == nil {
		return Brief{}, 0, ErrNoBrief
	}
	j := list[i]
	rev, err := c.CurrentScope(ctx)
	switch {
	case err != nil:
		return Brief{}, 0, err
	case j.ApprovedAt.IsZero():
		return Brief{}, 0, fmt.Errorf("%w: the operator has not approved the plan", ErrNoBrief)
	case j.State != JobRunning:
		return Brief{}, 0, fmt.Errorf("%w: the job is not running", ErrNoBrief)
	case j.Brief.Revision != rev.Number:
		return Brief{}, 0, ErrScopeMoved
	}
	return *j.Brief, j.Limits.Time - j.Used.Time, nil
}

// ErrNoBrief means there is nothing that lets the agent work alone.
var ErrNoBrief = errors.New("the operator has not approved a brief")
