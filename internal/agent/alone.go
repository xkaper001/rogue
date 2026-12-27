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
	add(b.Passwords, "password guessing, if it is useful")
	add(b.Exploits, "attacks and changing data")
	return fmt.Sprintf("Allowed: %s.\nNot allowed: %s.\n", strings.Join(can, ", "), strings.Join(append(not, "anything outside the scope"), ", "))
}
