package casefile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// State is where an action has got to.
type State string

// The states.
const (
	StateProposed    State = "proposed"
	StateWaiting     State = "waiting_approval"
	StateQueued      State = "queued"
	StateHeld        State = "held"
	StateRunning     State = "running"
	StateDone        State = "done"
	StateFailed      State = "failed"
	StateRefused     State = "refused"
	StateDeclined    State = "declined"
	StateSkipped     State = "skipped"
	StateInterrupted State = "interrupted"
	StateCancelled   State = "cancelled"
)

// ErrWrongState means an action cannot do that from where it is, for example
// run again after it finished.
var ErrWrongState = errors.New("the action is no longer in a state that allows this")

// next lists the moves that are allowed. A state that is missing is final.
var next = map[State][]State{
	StateProposed: {StateWaiting, StateQueued, StateHeld, StateRefused, StateDeclined, StateSkipped, StateCancelled},
	StateWaiting:  {StateQueued, StateHeld, StateRefused, StateDeclined, StateSkipped, StateCancelled, StateInterrupted},
	StateQueued:   {StateRunning, StateWaiting, StateHeld, StateRefused, StateSkipped, StateFailed, StateCancelled, StateInterrupted},
	StateHeld:     {StateQueued, StateWaiting, StateRefused, StateSkipped, StateCancelled, StateInterrupted},
	StateRunning:  {StateDone, StateFailed, StateCancelled, StateInterrupted},
}

func (s State) final() bool { return next[s] == nil }

func (s State) needsReason() bool {
	return slices.Contains([]State{StateFailed, StateRefused, StateSkipped, StateHeld, StateInterrupted}, s)
}

// ThisComputer is the tools host that ends its tools when Rogue closes.
const ThisComputer = "this computer"

// ActionTarget is one thing an action reaches, and what the scope said.
type ActionTarget struct{ Target, Verdict string }

// NewAction describes an action before it is saved.
type NewAction struct {
	Actor, Kind string
	Command     string            // with placeholders in place of credentials
	Fields      map[string]string // of a built-in action
	ToolsHost   string
	Risk        string
	State       State
	Reason      string
	TimeLimit   time.Duration
	Targets     []ActionTarget
	Job, Step   int64 // of the agent's plan, or 0
}

// Action is a saved action.
type Action struct {
	ID int64
	NewAction
	ScopeRevision int64 // 0 if there was no scope yet
	StartedAt     time.Time
	EndedAt       time.Time
	Tool          Tool
}

// Tool is the program that ran.
type Tool struct{ Path, Version, Hash string }

// AddAction saves a new action under the current scope revision.
func (c *Case) AddAction(ctx context.Context, n NewAction) (id int64, err error) {
	if n.State == StateRunning || n.State == StateDone {
		return 0, ErrWrongState
	}
	if n.State.needsReason() && n.Reason == "" {
		return 0, fmt.Errorf("say why the action is %s", n.State)
	}
	fields, err := json.Marshal(n.Fields)
	if err != nil {
		return 0, err
	}
	if n.Fields == nil {
		fields = []byte("{}")
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		var ended any
		if n.State.final() {
			ended = tx.now.UnixMilli()
		}
		if id, err = tx.insert(`INSERT INTO actions (actor, kind, command, fields, tools_host, risk, state, reason, time_limit, ended_at, job, plan_step, scope_revision)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, nullif(?, 0), nullif(?, 0), (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1))`,
			n.Actor, n.Kind, n.Command, string(fields), n.ToolsHost, n.Risk, n.State, n.Reason, n.TimeLimit.Milliseconds(), ended, n.Job, n.Step); err != nil {
			return err
		}
		for _, t := range n.Targets {
			if _, err := tx.exec("INSERT INTO action_targets (action, target, verdict) VALUES (?, ?, ?)", id, t.Target, t.Verdict); err != nil {
				return err
			}
		}
		return tx.Log(n.Actor, "action_"+string(n.State), map[string]any{
			"action": id, "kind": n.Kind, "command": n.Command, "host": n.ToolsHost, "targets": n.Targets, "reason": n.Reason,
		})
	})
	return id, err
}

// Action returns one action.
func (c *Case) Action(ctx context.Context, id int64) (Action, error) {
	a := Action{ID: id}
	var limit, started, ended int64
	var fields string
	err := c.db.QueryRowContext(ctx, `SELECT a.actor, a.kind, a.command, a.fields, a.tools_host, a.risk, a.state, a.reason, coalesce(a.time_limit, 0),
		coalesce(a.started_at, 0), coalesce(a.ended_at, 0), coalesce(r.number, 0), a.tool_path, a.tool_version, a.tool_hash, coalesce(a.job, 0), coalesce(a.plan_step, 0)
		FROM actions a LEFT JOIN scope_revisions r ON r.id = a.scope_revision WHERE a.id = ?`, id).Scan(
		&a.Actor, &a.Kind, &a.Command, &fields, &a.ToolsHost, &a.Risk, &a.State, &a.Reason, &limit,
		&started, &ended, &a.ScopeRevision, &a.Tool.Path, &a.Tool.Version, &a.Tool.Hash, &a.Job, &a.Step)
	if errors.Is(err, sql.ErrNoRows) {
		return Action{}, fmt.Errorf("there is no action %d", id)
	} else if err != nil {
		return Action{}, err
	}
	if err := json.Unmarshal([]byte(fields), &a.Fields); err != nil {
		return Action{}, err
	}
	a.TimeLimit = time.Duration(limit) * time.Millisecond
	if started != 0 {
		a.StartedAt = time.UnixMilli(started).UTC()
	}
	if ended != 0 {
		a.EndedAt = time.UnixMilli(ended).UTC()
	}
	rows, err := c.db.QueryContext(ctx, "SELECT target, verdict FROM action_targets WHERE action = ? ORDER BY id", id)
	if err != nil {
		return Action{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var t ActionTarget
		if err := rows.Scan(&t.Target, &t.Verdict); err != nil {
			return Action{}, err
		}
		a.Targets = append(a.Targets, t)
	}
	return a, rows.Err()
}

// MoveAction changes the state of an action, if that move is allowed.
func (c *Case) MoveAction(ctx context.Context, who string, id int64, to State, reason string) error {
	return c.Tx(ctx, func(tx *Tx) error { return tx.moveAction(who, id, to, reason) })
}

func (t *Tx) moveAction(who string, id int64, to State, reason string) error {
	if to.needsReason() && reason == "" {
		return fmt.Errorf("say why the action is %s", to)
	}
	var from State
	if err := t.tx.QueryRowContext(t.ctx, "SELECT state FROM actions WHERE id = ?", id).Scan(&from); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("there is no action %d", id)
	} else if err != nil {
		return err
	}
	if !slices.Contains(next[from], to) {
		return fmt.Errorf("%w: from %s to %s", ErrWrongState, from, to)
	}
	var started, ended any
	if to == StateRunning {
		started = t.now.UnixMilli()
	}
	if to.final() {
		ended = t.now.UnixMilli()
	}
	if _, err := t.exec("UPDATE actions SET state = ?, reason = ?, started_at = coalesce(?, started_at), ended_at = ? WHERE id = ?",
		to, reason, started, ended, id); err != nil {
		return err
	}
	return t.Log(who, "action_"+string(to), map[string]any{"action": id, "reason": reason})
}

// SetTool records which program is about to run.
func (c *Case) SetTool(ctx context.Context, id int64, tool Tool) error {
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE actions SET tool_path = ?, tool_version = ?, tool_hash = ? WHERE id = ?", tool.Path, tool.Version, tool.Hash, id); err != nil {
			return err
		}
		return tx.Log("rogue", "tool_used", map[string]any{"action": id, "path": tool.Path, "version": tool.Version, "sha256": tool.Hash})
	})
}

// interrupt closes what was still open when Rogue last stopped. Nothing is
// started again by itself. A tool on a remote host may still run, or have ended
// with nobody there: the engine finds out.
func (c *Case) interrupt(ctx context.Context) error {
	return c.Tx(ctx, func(tx *Tx) error {
		rows, err := tx.tx.QueryContext(ctx, "SELECT id FROM actions WHERE state IN ('queued', 'held', 'waiting_approval') OR state = 'running' AND tools_host = ?", ThisComputer)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return errors.Join(err, rows.Close())
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, id := range ids {
			if err := tx.moveAction("rogue", id, StateInterrupted, "Rogue stopped before this finished"); err != nil {
				return err
			}
		}
		return nil
	})
}

// Running lists the actions that run, oldest first.
func (c *Case) Running(ctx context.Context) ([]Action, error) {
	ids, err := query(ctx, c, "SELECT id FROM actions WHERE state = 'running' ORDER BY id", nil, func(scan func(...any) error, id *int64) error { return scan(id) })
	if err != nil {
		return nil, err
	}
	var out []Action
	for _, id := range ids {
		a, err := c.Action(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// Decline is a kind of action the operator said no to. See package action.
type Decline struct{ Kind, Target, Via string }

var errPersonOnly = errors.New("only a person can do this")

// Answer records what the operator said about an action that waits for them.
func (c *Case) Answer(ctx context.Context, who string, id int64, yes bool, declines []Decline) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		var state State
		if err := tx.tx.QueryRowContext(ctx, "SELECT state FROM actions WHERE id = ?", id).Scan(&state); err != nil {
			return err
		}
		if state != StateWaiting {
			return fmt.Errorf("%w: it is %s", ErrWrongState, state)
		}
		answer, to := "declined", StateDeclined
		if yes {
			answer, to = "approved", StateQueued
		}
		if _, err := tx.exec(`INSERT INTO approvals (action, command, tools_host, answer, answered_by, answered_at)
			SELECT id, command, tools_host, ?, ?, ? FROM actions WHERE id = ?`, answer, who, tx.now.UnixMilli(), id); err != nil {
			return err
		}
		if !yes {
			for _, d := range declines {
				if _, err := tx.exec("INSERT INTO declines (target, kind, via, said_by, said_at) VALUES (?, ?, ?, ?, ?)", d.Target, d.Kind, d.Via, who, tx.now.UnixMilli()); err != nil {
					return err
				}
			}
		}
		return tx.moveAction(who, id, to, "")
	})
}

// Declines lists what the operator said no to and has not asked for since.
func (c *Case) Declines(ctx context.Context) ([]Decline, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT DISTINCT kind, target, via FROM declines WHERE cleared_at IS NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Decline
	for rows.Next() {
		var d Decline
		if err := rows.Scan(&d.Kind, &d.Target, &d.Via); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ClearDecline is for when the operator asks for something they declined.
func (c *Case) ClearDecline(ctx context.Context, who string, d Decline) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("UPDATE declines SET cleared_at = ? WHERE cleared_at IS NULL AND kind = ? AND target = ? AND via = ?",
			tx.now.UnixMilli(), d.Kind, d.Target, d.Via); err != nil {
			return err
		}
		return tx.Log(who, "decline_cleared", map[string]any{"kind": d.Kind, "target": d.Target})
	})
}

// Allowance is one "always allow". See package action.
type Allowance struct {
	Kind, Target string
	Fields       map[string]string
	Limits       map[string]int
}

const allowanceLasts = 24 * time.Hour

// AlwaysAllow saves an allowance for a day, under the current scope revision.
func (c *Case) AlwaysAllow(ctx context.Context, who string, a Allowance) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	fields, err1 := json.Marshal(a.Fields)
	limits, err2 := json.Marshal(a.Limits)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec(`INSERT INTO always_allowed (kind, target, fields, limits, scope_revision, allowed_by, allowed_at, ends_at)
			VALUES (?, ?, ?, ?, (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1), ?, ?, ?)`,
			a.Kind, a.Target, string(fields), string(limits), who, tx.now.UnixMilli(), tx.now.Add(allowanceLasts).UnixMilli()); err != nil {
			return err
		}
		return tx.Log(who, "always_allowed", map[string]any{"kind": a.Kind, "target": a.Target, "fields": a.Fields, "limits": a.Limits})
	})
}

// ClearAllowances ends every "always allow" of this workspace.
func (c *Case) ClearAllowances(ctx context.Context, who string) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("DELETE FROM always_allowed"); err != nil {
			return err
		}
		return tx.Log(who, "always_allowed_cleared", nil)
	})
}

// Before looks for the same step in the past. SaidNo means the operator declined
// it and did not run it themselves later. Interrupted means it was cut off, and
// nobody finished it since.
func (c *Case) Before(ctx context.Context, kind, command string) (saidNo, interrupted bool, err error) {
	err = c.db.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM actions a WHERE a.kind = ?1 AND a.command = ?2 AND a.actor = 'agent' AND a.state = 'declined'
			AND NOT EXISTS (SELECT 1 FROM actions b WHERE b.id > a.id AND b.kind = a.kind AND b.command = a.command AND b.actor = 'operator')),
		EXISTS (SELECT 1 FROM actions a WHERE a.kind = ?1 AND a.command = ?2 AND a.state = 'interrupted'
			AND NOT EXISTS (SELECT 1 FROM actions b WHERE b.id > a.id AND b.kind = a.kind AND b.command = a.command AND b.state = 'done'))`,
		kind, command).Scan(&saidNo, &interrupted)
	return saidNo, interrupted, err
}

// EvidenceOf lists the evidence an action made.
func (c *Case) EvidenceOf(ctx context.Context, action int64) ([]int64, error) {
	return query(ctx, c, "SELECT number FROM evidence WHERE action = ? AND deleted_at IS NULL ORDER BY number", []any{action},
		func(scan func(...any) error, n *int64) error { return scan(n) })
}

// Allowances lists what still holds at this time, for the current revision.
func (c *Case) Allowances(ctx context.Context, now time.Time) ([]Allowance, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT kind, target, fields, limits FROM always_allowed
		WHERE ends_at > ? AND scope_revision = (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1)`, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Allowance
	for rows.Next() {
		var a Allowance
		var fields, limits string
		if err := rows.Scan(&a.Kind, &a.Target, &fields, &limits); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(fields), &a.Fields), json.Unmarshal([]byte(limits), &a.Limits)); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LastActions lists the newest actions, newest first.
func (c *Case) LastActions(ctx context.Context, most int) ([]Action, error) {
	return c.actions(ctx, "SELECT id FROM actions ORDER BY id DESC LIMIT ?", most)
}

const mostSkipped = 100

// SkippedOf lists what the agent asked for while it worked on a goal and what did
// not run, oldest first.
func (c *Case) SkippedOf(ctx context.Context, job int64) ([]Action, error) {
	return c.actions(ctx, "SELECT id FROM actions WHERE job = ? AND actor = 'agent' AND state IN ('skipped', 'refused') ORDER BY id LIMIT ?", job, mostSkipped)
}

func (c *Case) actions(ctx context.Context, list string, args ...any) ([]Action, error) {
	rows, err := c.db.QueryContext(ctx, list, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out := make([]Action, 0, len(ids))
	for _, id := range ids {
		a, err := c.Action(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// Blocked is a run of ports the gateway stopped an action from reaching.
type Blocked struct {
	Address, Protocol string
	First, Last       int // 0 if the protocol has no ports
}

func (b Blocked) String() string {
	switch {
	case b.First == 0:
		return fmt.Sprintf("%s (%s)", b.Address, b.Protocol)
	case b.First == b.Last:
		return fmt.Sprintf("%s port %d/%s", b.Address, b.First, b.Protocol)
	}
	return fmt.Sprintf("%s ports %d-%d/%s", b.Address, b.First, b.Last, b.Protocol)
}

// AddBlocked saves what the gateway stopped.
func (c *Case) AddBlocked(ctx context.Context, action int64, list []Blocked) error {
	return c.Tx(ctx, func(tx *Tx) error {
		for _, b := range list {
			if _, err := tx.exec("INSERT INTO blocked_connections (action, address, protocol, port, last_port, at) VALUES (?, ?, ?, ?, ?, ?)",
				action, b.Address, b.Protocol, b.First, b.Last, tx.now.UnixMilli()); err != nil {
				return err
			}
		}
		return tx.Log("rogue", "blocked", map[string]any{"action": action, "destinations": len(list)})
	})
}

// BlockedBy lists what the gateway stopped, by action.
func (c *Case) BlockedBy(ctx context.Context) (map[int64][]Blocked, error) {
	type row struct {
		action int64
		Blocked
	}
	rows, err := query(ctx, c, "SELECT action, address, protocol, coalesce(port, 0), coalesce(last_port, port, 0) FROM blocked_connections WHERE action IS NOT NULL ORDER BY id", nil,
		func(scan func(...any) error, r *row) error {
			return scan(&r.action, &r.Address, &r.Protocol, &r.First, &r.Last)
		})
	out := map[int64][]Blocked{}
	for _, r := range rows {
		out[r.action] = append(out[r.action], r.Blocked)
	}
	return out, err
}

// AddTraffic saves where the traffic proxy went and what was refused there. It
// belongs to no action, because the operator's own browsing is in it too.
func (c *Case) AddTraffic(ctx context.Context, opened []string, blocked []Blocked) error {
	if len(opened)+len(blocked) == 0 {
		return nil
	}
	return c.Tx(ctx, func(tx *Tx) error {
		var names []string
		for _, b := range blocked {
			if _, err := tx.exec("INSERT INTO blocked_connections (action, address, protocol, port, last_port, at) VALUES (NULL, ?, ?, ?, ?, ?)",
				b.Address, b.Protocol, b.First, b.Last, tx.now.UnixMilli()); err != nil {
				return err
			}
			names = append(names, b.String())
		}
		details := map[string]any{}
		if len(opened) > 0 {
			details["opened"] = opened
		}
		if len(names) > 0 {
			details["blocked"] = names
		}
		return tx.Log("rogue", "proxy_traffic", details)
	})
}

// BlockedTraffic lists the last things the traffic proxy was not let through to,
// newest first.
func (c *Case) BlockedTraffic(ctx context.Context, most int) ([]Blocked, error) {
	return query(ctx, c, "SELECT address, protocol, coalesce(port, 0), coalesce(last_port, port, 0) FROM blocked_connections WHERE action IS NULL ORDER BY id DESC LIMIT ?", []any{most},
		func(scan func(...any) error, b *Blocked) error {
			return scan(&b.Address, &b.Protocol, &b.First, &b.Last)
		})
}
