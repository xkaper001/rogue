package agent

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
)

// planner is what the plan tools need besides the toolbox.
type planner struct {
	job      int64
	works    bool // on a goal
	skills   Skills
	waited   time.Duration // for the operator
	chose    bool          // the operator said no to the open step, or ran their own version
	finished string        // the last words, when the model has nothing left to do
	progress progress
}

func workTools() []tool {
	return []tool{
		{Tool{Name: "next_step", Help: "Plans the one next step and opens it. Finish the step before it first.", Fields: map[string]any{
			"what": text("one short line"), "why": text("the reason, in a few words, from what you know now")}, Required: []string{"what", "why"}}, (*toolbox).nextStep},
		{Tool{Name: "finish_step", Help: "Says how the open step ended.", Fields: map[string]any{
			"state":  map[string]any{"type": "string", "enum": []string{"done", "skipped", "failed"}},
			"result": text("one line on what it showed, with the evidence"), "reason": text("why it was skipped or failed")}, Required: []string{"state"}}, (*toolbox).finishStep},
		{Tool{Name: "finish_goal", Help: "Ends the work, when the goal is met or nothing sensible is left.", Fields: map[string]any{"summary": text("what was done, what was found with its evidence, and what is left")}, Required: []string{"summary"}}, (*toolbox).finishGoal},
	}
}

func (b *toolbox) plan(ctx context.Context) ([]casefile.Step, error) {
	j, err := b.e.Case().Job(ctx, b.job)
	return j.Plan, err
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

// open is the step that the agent works on, if there is one.
func (b *toolbox) open(ctx context.Context) (s casefile.Step, all []casefile.Step, ok bool, err error) {
	if all, err = b.plan(ctx); err != nil {
		return s, nil, false, err
	}
	i := slices.IndexFunc(all, func(s casefile.Step) bool { return !s.State.Ended() })
	if i < 0 {
		return s, all, false, nil
	}
	return all[i], all, true, nil
}

func (b *toolbox) nextStep(ctx context.Context, in args) (string, error) {
	s, all, ok, err := b.open(ctx)
	switch {
	case err != nil:
		return "", err
	case ok:
		return "", refuse("The step %q is still open. End it with finish_step first.", s.What)
	case len(all) >= mostSteps:
		return "", refuse("This goal has had %d steps, which is the most. Call finish_goal, and say what is left.", mostSteps)
	}
	if _, err := b.e.Case().AddStep(ctx, casefile.ByAgent, b.job, oneLine(in.str("what")), oneLine(in.str("why"))); err != nil {
		if ctx.Err() != nil {
			return "", err
		}
		return "", refuse("The step was not saved: %v.", err)
	}
	b.chose = false
	return "The step is open.", nil
}

func (b *toolbox) finishStep(ctx context.Context, in args) (string, error) {
	s, _, ok, err := b.open(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", refuse("No step is open.")
	}
	state, result, reason := casefile.StepState(in.str("state")), oneLine(in.str("result")), oneLine(in.str("reason"))
	if !state.Ended() {
		return "", refuse("A step ends as done, skipped or failed.")
	}
	if state == casefile.StepDone && result == "" {
		return "", refuse("Say in \"result\" what the step showed, in one line.")
	}
	if state != casefile.StepDone && reason == "" {
		reason = result
	}
	if missing, err := b.missing(ctx, result+" "+reason); err != nil {
		return "", err
	} else if len(missing) > 0 {
		return "", refuse("There is no %s. Name only evidence that exists.", strings.Join(missing, " or "))
	}
	if err := b.e.Case().MoveStep(ctx, casefile.ByAgent, s.ID, state, result, reason); err != nil {
		if ctx.Err() != nil {
			return "", err
		}
		return "", refuse("The step was not changed: %v.", err)
	}
	advice, err := b.learned(ctx, s)
	return "Saved." + advice, err
}

func (b *toolbox) finishGoal(ctx context.Context, in args) (string, error) {
	if s, _, ok, err := b.open(ctx); err != nil {
		return "", err
	} else if ok {
		return "", refuse("The step %q is not over yet. Finish it, or skip it with a reason.", s.What)
	}
	if missing, err := b.missing(ctx, in.str("summary")); err != nil {
		return "", err
	} else if len(missing) > 0 {
		return "", refuse("There is no %s. Name only evidence that exists.", strings.Join(missing, " or "))
	}
	b.finished = in.str("summary")
	return "The operator reads your summary now.", nil
}

// missing lists the IDs in a text that no evidence has.
func (b *toolbox) missing(ctx context.Context, text string) ([]string, error) {
	return Missing(ctx, b.e.Case(), text)
}

// Missing lists the evidence IDs in a text that do not exist in the case.
func Missing(ctx context.Context, c *casefile.Case, text string) ([]string, error) {
	named := evidenceName.FindAllString(text, -1)
	if len(named) == 0 {
		return nil, nil
	}
	list, err := c.EvidenceList(ctx)
	if err != nil {
		return nil, err
	}
	have := map[int64]bool{}
	for _, e := range list {
		have[e.Number] = true
	}
	deleted, err := c.DeletedEvidence(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range deleted {
		have[e.Number] = true
	}
	var out []string
	for _, id := range named {
		if n, err := evidenceNumber(id); (err != nil || !have[n]) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// running is the step that an action belongs to.
func (b *toolbox) running(ctx context.Context) (int64, error) {
	s, _, ok, err := b.open(ctx)
	if err == nil && !ok {
		err = refuse("Plan it with next_step first, so that the operator sees what it is for.")
	}
	return s.ID, err
}
