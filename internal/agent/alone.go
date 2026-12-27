package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
)

// alone reports whether nobody watches: the agent works on a goal by its brief.
func (r *run) alone() bool { return r.mode == action.Autonomous && r.phase == works }

const hoursCheck = time.Minute

// guard runs before every request to the AI and every tool while nobody watches.
// The engine refuses the same things by itself. This stops the work, instead of
// letting the agent run into one refusal after the other.
func (r *run) guard(ctx context.Context) error {
	if !r.alone() {
		return nil
	}
	for waits := false; ; waits = true {
		if err := r.c().UseJob(r.save(), r.job, r.total()); err != nil { // the engine reads the time that is left
			return err
		}
		if err := r.a.o.Engine.CanWorkAlone(); err != nil {
			return pause("%w", err)
		}
		_, left, err := r.c().BriefInForce(ctx, r.job)
		switch {
		case errors.Is(err, casefile.ErrNoBrief), errors.Is(err, casefile.ErrScopeMoved):
			return pause("%w", err)
		case err != nil:
			return err
		case left <= 0:
			return reached("%s of work", hours(r.limits.Time))
		case r.a.o.Mode() != r.mode:
			return pause("the mode was changed")
		}
		rev, err := r.c().CurrentScope(ctx)
		if err != nil {
			return err
		}
		now := r.a.o.Now()
		if _, err := rev.Terms.Allowed(now); err == nil {
			if waits {
				r.show(func(v *View) { v.Until = time.Time{} })
			}
			return nil
		} else if at, ok := rev.Terms.Opens(now); !ok {
			return pause("%w", err)
		} else {
			r.show(func(v *View) { v.Until = at })
			// In short parts, because a computer that slept wakes up late, and the
			// mode or the scope may change meanwhile.
			if err := r.a.o.Sleep(ctx, min(at.Sub(now), hoursCheck)); err != nil {
				return err
			}
			r.box.waited += r.a.o.Now().Sub(now)
		}
	}
}

// briefShares reports whether the brief lets the agent read something: only what
// its own job made.
func (r *run) briefShares(ctx context.Context, what string) (bool, error) {
	b, _, err := r.c().BriefInForce(ctx, r.job)
	if err != nil || !b.Evidence {
		return false, err
	}
	number, err := evidenceNumber(what)
	if err != nil {
		return false, nil //nolint:nilerr // a file, which no job made
	}
	job, err := r.c().JobOf(ctx, number)
	return job == r.job, err
}

func hours(d time.Duration) string {
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	if strings.Contains(s, "h") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// briefText tells the model what its brief allows.
func briefText(b casefile.Brief) string {
	var can, not []string
	add := func(yes bool, what string) {
		if yes {
			can = append(can, what)
		} else {
			not = append(not, what)
		}
	}
	for _, k := range action.Kinds() {
		add(slices.Contains(b.Kinds, string(k)), string(k))
	}
	add(b.Commands, "your own commands with shell")
	add(b.Passwords, "password guessing")
	add(b.Exploits, "attacks and changing data")
	return fmt.Sprintf("Allowed: %s.\nNot allowed: %s.\n", strings.Join(can, ", "), strings.Join(append(not, "anything outside the scope"), ", ")) + useful(b)
}

func useful(b casefile.Brief) string {
	if !b.Passwords {
		return ""
	}
	return "Guess passwords only if that is useful for the goal.\n"
}

// SetBrief is SetGoal for work that nobody watches. The brief is what the
// operator just approved.
func (a *Agent) SetBrief(ctx context.Context, target, goal string, b casefile.Brief, l casefile.Limits) error {
	if a.o.Mode() != action.Autonomous {
		return ErrMode
	}
	if err := a.o.Engine.CanWorkAlone(); err != nil {
		return err
	}
	return a.newGoal(ctx, target, casefile.GoalJob{Goal: goal, Mode: casefile.Autonomous, Brief: &b, Limits: l})
}

// ChangeBrief gives the goal another brief, or approves the same one for a scope
// that changed. The agent stands still until it is told to go on.
func (a *Agent) ChangeBrief(ctx context.Context, b casefile.Brief, l casefile.Limits) error {
	if err := a.Stop(ctx); err != nil {
		return err
	}
	g, err := a.Goal(ctx)
	if err != nil {
		return err
	}
	if g == nil {
		return errNoGoal
	}
	return a.c().ChangeBrief(ctx, casefile.ByOperator, g.ID, b, l)
}

// ScopeChanged stops work that was approved for another scope.
func (a *Agent) ScopeChanged(ctx context.Context) error {
	a.mu.Lock()
	alone := a.now != nil && a.now.alone()
	a.mu.Unlock()
	if !alone {
		return nil
	}
	return a.halt(ctx, casefile.ErrScopeMoved)
}

// mayWorkOn reports whether the mode suits a goal. One that has a brief may also
// go on in Assist, where the operator sees each step.
func (a *Agent) mayWorkOn(g casefile.GoalJob) error {
	switch a.o.Mode() {
	case action.Assist:
		return nil
	case action.Autonomous:
		if g.Mode != casefile.Autonomous {
			return ErrNeedsBrief
		}
		return nil
	}
	return ErrMode
}
