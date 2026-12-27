package casefile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Tick is what a person decided about an item of a checklist. What the case
// proves is never saved, so it goes away together with its proof.
type Tick struct {
	Target, Item string
	Skipped      bool
	Reason, Who  string
	At           time.Time
}

// Tick saves what a person decided about an item. Only a person may do this.
func (c *Case) Tick(ctx context.Context, who string, t Tick) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	if t.Target == "" || t.Item == "" {
		return errors.New("a tick needs a target and an item")
	}
	if t.Reason = strings.TrimSpace(t.Reason); t.Reason == "" {
		return errors.New("say why")
	}
	state := "done"
	if t.Skipped {
		state = "skipped"
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec(`INSERT INTO checklist (target, item, state, reason, who, at) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (target, item) DO UPDATE SET state = excluded.state, reason = excluded.reason, who = excluded.who, at = excluded.at`,
			t.Target, t.Item, state, t.Reason, who, tx.now.UnixMilli()); err != nil {
			return err
		}
		return tx.Log(who, "checklist_"+state, map[string]any{"target": t.Target, "item": t.Item, "reason": t.Reason})
	})
}

// Untick takes back what a person decided.
func (c *Case) Untick(ctx context.Context, who, target, item string) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		r, err := tx.exec("DELETE FROM checklist WHERE target = ? AND item = ?", target, item)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return errors.Join(err, errors.New("nobody ticked or skipped that"))
		}
		return tx.Log(who, "checklist_open", map[string]any{"target": target, "item": item})
	})
}

// Ticks lists what people decided about a target.
func (c *Case) Ticks(ctx context.Context, target string) ([]Tick, error) {
	return query(ctx, c, "SELECT target, item, state = 'skipped', reason, who, at FROM checklist WHERE target = ? ORDER BY id", []any{target},
		func(scan func(...any) error, t *Tick) error {
			var at int64
			err := scan(&t.Target, &t.Item, &t.Skipped, &t.Reason, &t.Who, &at)
			t.At = when(at)
			return err
		})
}

// Work is an action that did what it was asked to.
type Work struct {
	Kind, Evidence string
	Fields         map[string]string
}

// Finished lists the actions that ended well, oldest first. Leaves out what
// failed, was cut off, was blocked from something, or lost its evidence:
// none of those prove that anything was looked at.
func (c *Case) Finished(ctx context.Context) ([]Work, error) {
	return query(ctx, c, `SELECT a.kind, a.fields, e.number FROM actions a JOIN evidence e ON e.action = a.id
		WHERE a.state = 'done' AND NOT e.incomplete AND e.deleted_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM blocked_connections b WHERE b.action = a.id) ORDER BY e.number`, nil,
		func(scan func(...any) error, w *Work) error {
			var fields string
			var number int64
			if err := scan(&w.Kind, &fields, &number); err != nil {
				return err
			}
			w.Evidence = evidenceID(number)
			return json.Unmarshal([]byte(fields), &w.Fields)
		})
}
