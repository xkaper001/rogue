package engine

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
)

// ErrWrongHost means the typed name is not the one that needs approving.
var ErrWrongHost = errors.New("that is not the host this action would reach")

// ErrNotConfirmed means Proposal.Confirm was not answered.
var ErrNotConfirmed = errors.New("the warning needs its own yes first")

// Approve lets a waiting action run once. For a host outside the scope, typed
// must be its name. Confirmed says that the operator answered yes to
// Proposal.Confirm, if there was one.
func (e *Engine) Approve(ctx context.Context, id int64, typed string, confirmed bool) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	if j.need == action.TypeHost && !slices.Equal(j.names, strings.Fields(typed)) {
		e.mu.Unlock()
		return ErrWrongHost
	}
	if j.confirm != "" && !confirmed {
		e.mu.Unlock()
		return ErrNotConfirmed
	}
	if err := e.c.Answer(ctx, string(operator), id, true, nil); err != nil {
		e.mu.Unlock()
		return err
	}
	j.approved = true
	e.queue = append(e.queue, id)
	e.mu.Unlock()
	e.emit(Event{Action: id, State: casefile.StateQueued})
	e.startNext()
	return nil
}

// ApproveAlways lets a waiting action run, and the same action again for a day
// without asking.
func (e *Engine) ApproveAlways(ctx context.Context, id int64) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved || !j.always {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	if j.confirm != "" {
		e.mu.Unlock()
		return ErrNotConfirmed
	}
	g := j.grant
	e.mu.Unlock()
	if err := e.c.AlwaysAllow(ctx, string(operator), casefile.Allowance{Kind: string(g.Kind), Target: g.Target, Fields: g.Fields, Limits: g.Limits}); err != nil {
		return err
	}
	return e.Approve(ctx, id, "", false)
}

// Replace runs the operator's own version of a step the agent asked for. The
// agent's step ends without running, and Replaced leads to the new one.
func (e *Engine) Replace(ctx context.Context, id int64, ask Ask) (Proposal, error) {
	e.mu.Lock()
	j := e.jobs[id]
	waiting := j != nil && !j.running && !j.approved && j.ask.Actor == action.Agent
	e.mu.Unlock()
	if !waiting {
		return Proposal{}, casefile.ErrWrongState
	}
	ask.Actor = operator
	p, err := e.Propose(ctx, ask)
	if err != nil || p.Answer == action.Refuse {
		return p, err
	}
	e.mu.Lock()
	e.replaced[id] = p.ID
	e.mu.Unlock()
	return p, e.drop(ctx, id, casefile.StateCancelled, "the operator ran their own version of it")
}

// Undecided reports whether an action still waits for the operator's answer.
func (e *Engine) Undecided(id int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	j := e.jobs[id]
	return j != nil && !j.running && !j.approved && (j.need == action.Ask || j.need == action.TypeHost)
}

// Replaced is the action that the operator ran instead of this one, or 0.
func (e *Engine) Replaced(id int64) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.replaced[id]
}

// Decline records a no. The agent may not try the same thing again.
func (e *Engine) Decline(ctx context.Context, id int64) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil || j.running || j.approved {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	var declines []casefile.Decline
	if j.ask.Actor == action.Agent {
		for _, d := range action.DeclinesFrom(j.request) {
			declines = append(declines, casefile.Decline{Kind: string(d.Kind), Target: d.Target, Via: d.Via})
		}
	}
	err := e.c.Answer(ctx, string(operator), id, false, declines)
	if err == nil {
		delete(e.jobs, id)
		close(j.done)
	}
	e.mu.Unlock()
	if err == nil {
		e.emit(Event{Action: id, State: casefile.StateDeclined})
	}
	return err
}
