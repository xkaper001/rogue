package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
)

const mostSteps = 12

// planner is what the plan tools need besides the toolbox.
type planner struct {
	job    int64
	works  bool // on an approved plan
	skills Skills
	waited time.Duration // for the operator
	// finished is set when the model has nothing left to do.
	planned  bool
	finished string
}

func stepsField(numbered bool) map[string]any {
	fields := map[string]any{"what": text("one short line"), "why": text("the reason, in a few words"),
		"after": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "numbers of the steps in this list that must be over first"}}
	if numbered {
		fields["number"] = whole("its number in the plan now, or nothing for a new step")
	}
	return map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": fields, "required": []string{"what"}}}
}

func planTools() []tool {
	return []tool{{Tool{Name: "propose_plan", Help: "Gives the operator your plan to approve.", Fields: map[string]any{"steps": stepsField(false)}, Required: []string{"steps"}}, (*toolbox).proposePlan}}
}

func workTools() []tool {
	number := whole("the number of the step in the plan")
	return []tool{
		{Tool{Name: "start_step", Help: "Says which step you work on now.", Fields: map[string]any{"number": number}, Required: []string{"number"}}, (*toolbox).startStep},
		{Tool{Name: "finish_step", Help: "Says how a step ended.", Fields: map[string]any{"number": number,
			"state":  map[string]any{"type": "string", "enum": []string{"done", "skipped", "failed"}},
			"result": text("one line, with the evidence that shows it"), "reason": text("why it was skipped or failed")}, Required: []string{"number", "state"}}, (*toolbox).finishStep},
		{Tool{Name: "change_plan", Help: "Replaces the plan. List every step that should stay, with its number. Steps that have started always stay.",
			Fields: map[string]any{"steps": stepsField(true), "reason": text("why, in one line")}, Required: []string{"steps", "reason"}}, (*toolbox).changePlan},
		{Tool{Name: "finish_goal", Help: "Ends the work, once every step is over.", Fields: map[string]any{"summary": text("what was done, what was found with its evidence, and what is left")}, Required: []string{"summary"}}, (*toolbox).finishGoal},
	}
}

func (b *toolbox) plan(ctx context.Context) ([]casefile.Step, error) {
	j, err := b.e.Case().Job(ctx, b.job)
	return j.Plan, err
}

// steps reads a plan that the model wrote. Old is the plan it may keep steps of.
func steps(in args, old []casefile.Step) ([]casefile.Step, error) {
	list, _ := in["steps"].([]any)
	if s, ok := in["steps"].(string); ok { // some models write the list as text
		if json.Unmarshal([]byte(s), &list) != nil {
			list = nil
		}
	}
	if len(list) == 0 {
		return nil, refuse("The plan has no steps.")
	}
	if len(list) > mostSteps {
		return nil, refuse("A plan has at most %d steps. Join some of them.", mostSteps)
	}
	var out []casefile.Step
	for i, v := range list {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, refuse("Step %d is not an object with the field \"what\".", i+1)
		}
		a := args(m)
		s := casefile.Step{What: oneLine(a.str("what")), Why: oneLine(a.str("why"))}
		if n := a.num("number"); n > 0 && old != nil {
			if n > len(old) {
				return nil, refuse("There is no step %d.", n)
			}
			o := old[n-1]
			s.ID = o.ID
			if s.What == "" || o.State != casefile.StepWaiting {
				s.What, s.Why = o.What, o.Why
			}
		}
		for _, x := range a.list("after") {
			s.After = append(s.After, args{"n": x}.num("n"))
		}
		out = append(out, s)
	}
	return out, nil
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

func (b *toolbox) setPlan(ctx context.Context, list []casefile.Step, reason string) error {
	if err := b.e.Case().SetPlan(ctx, casefile.ByAgent, b.job, list, reason); err != nil {
		if ctx.Err() != nil {
			return err
		}
		return refuse("The plan was not saved: %v.", err)
	}
	return nil
}

func (b *toolbox) proposePlan(ctx context.Context, in args) (string, error) {
	list, err := steps(in, nil)
	if err == nil {
		err = b.setPlan(ctx, list, "the agent's plan")
	}
	if err != nil {
		return "", err
	}
	b.planned = true
	return "The operator looks at the plan now.", nil
}

func (b *toolbox) changePlan(ctx context.Context, in args) (string, error) {
	old, err := b.plan(ctx)
	if err != nil {
		return "", err
	}
	list, err := steps(in, old)
	if err != nil {
		return "", err
	}
	// Whatever has started stays, in front, even if the model forgot it.
	var kept []casefile.Step
	for _, o := range old {
		if o.State != casefile.StepWaiting && !slices.ContainsFunc(list, func(s casefile.Step) bool { return s.ID == o.ID }) {
			kept = append(kept, o)
		}
	}
	for i := range list {
		for j := range list[i].After {
			list[i].After[j] += len(kept)
		}
	}
	for i := range kept {
		kept[i].After = nil
	}
	if err := b.setPlan(ctx, append(kept, list...), oneLine(in.str("reason"))); err != nil {
		return "", err
	}
	now, err := b.plan(ctx)
	return planText(now), err
}

func (b *toolbox) step(ctx context.Context, in args) (casefile.Step, []casefile.Step, error) {
	list, err := b.plan(ctx)
	if err != nil {
		return casefile.Step{}, nil, err
	}
	n := in.num("number")
	if n < 1 || n > len(list) {
		return casefile.Step{}, nil, refuse("There is no step %q. The plan has steps 1 to %d.", in.str("number"), len(list))
	}
	return list[n-1], list, nil
}

func (b *toolbox) startStep(ctx context.Context, in args) (string, error) {
	s, all, err := b.step(ctx, in)
	if err != nil {
		return "", err
	}
	if s.State.Ended() {
		return "", refuse("Step %d is already over.", in.num("number"))
	}
	for i, o := range all {
		if o.State == casefile.StepRunning && o.ID != s.ID {
			return "", refuse("Finish step %d first.", i+1)
		}
	}
	for _, n := range s.After {
		if !all[n-1].State.Ended() {
			return "", refuse("It has to wait for step %d.", n)
		}
	}
	if err := b.e.Case().MoveStep(ctx, casefile.ByAgent, s.ID, casefile.StepRunning, "", ""); err != nil {
		return "", err
	}
	if s.State == casefile.StepInterrupted {
		return "Started. This step was cut off before, so look at what it already did.", nil
	}
	return "Started.", nil
}

func (b *toolbox) finishStep(ctx context.Context, in args) (string, error) {
	s, _, err := b.step(ctx, in)
	if err != nil {
		return "", err
	}
	state, result, reason := casefile.StepState(in.str("state")), oneLine(in.str("result")), oneLine(in.str("reason"))
	if !state.Ended() {
		return "", refuse("A step ends as done, skipped or failed.")
	}
	if state == casefile.StepDone && s.State != casefile.StepRunning {
		return "", refuse("Step %d was not started, so it cannot be done. Start it, or skip it with a reason.", in.num("number"))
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
	return "Saved.", nil
}

func (b *toolbox) finishGoal(ctx context.Context, in args) (string, error) {
	list, err := b.plan(ctx)
	if err != nil {
		return "", err
	}
	for i, s := range list {
		if !s.State.Ended() {
			return "", refuse("Step %d is not over yet. Finish it, or skip it with a reason.", i+1)
		}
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

// running is the step that the agent works on, or 0.
func (b *toolbox) running(ctx context.Context) (int64, error) {
	list, err := b.plan(ctx)
	if err != nil {
		return 0, err
	}
	i := slices.IndexFunc(list, func(s casefile.Step) bool { return s.State == casefile.StepRunning })
	if i < 0 {
		return 0, refuse("Say with start_step which step this belongs to first.")
	}
	return list[i].ID, nil
}
