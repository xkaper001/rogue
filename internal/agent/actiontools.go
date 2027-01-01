package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
)

// Card is a step of the agent that waits for the operator, or that runs.
type Card struct {
	engine.Proposal
	Why      string // what the agent says. Nothing checks it
	Evidence []string
}

// paused stops the work until the operator, or the clock, changes something.
type paused struct{ error }

func pause(format string, a ...any) error { return paused{fmt.Errorf(format, a...)} }

// actTools can reach a target, always through the action engine.
func actTools() []tool {
	var kinds []string
	var help strings.Builder
	help.WriteString("Runs one of Rogue's own actions. Prefer it to shell. Fields for each kind:")
	for _, k := range action.Kinds() {
		kinds = append(kinds, string(k))
		help.WriteString("\n" + string(k) + ": ")
		for i, f := range action.Fields(k) {
			if i > 0 {
				help.WriteString(", ")
			}
			help.WriteString(f.Name)
			if f.Choices != nil {
				help.WriteString(" (" + strings.Join(f.Choices, "|") + ")")
			}
			if f.Default != "" {
				help.WriteString(" [" + f.Default + "]")
			}
		}
	}
	why := text("one sentence for the operator: why this step, and what you expect")
	shows := texts("IDs of evidence that made you want this step")
	return []tool{
		{Tool{Name: "run_action", Help: help.String(), Fields: map[string]any{"kind": map[string]any{"type": "string", "enum": kinds},
			"fields": map[string]any{"type": "object", "description": "the fields of this kind", "additionalProperties": map[string]any{"type": "string"}}, "why": why, "evidence": shows},
			Required: []string{"kind", "why"}}, (*toolbox).runAction},
		{Tool{Name: "shell", Help: "Runs one bash command on the tools host. The operator sees the exact command and decides. Name every target in the command itself. Write a login as {{cred:name}}, never as a password.",
			Fields: map[string]any{"command": text("the command"), "why": why, "evidence": shows}, Required: []string{"command", "why"}}, (*toolbox).shell},
	}
}

func (b *toolbox) runAction(ctx context.Context, in args) (string, error) {
	kind := action.Kind(in.str("kind"))
	if !kind.BuiltIn() {
		return "", refuse("There is no action %q.", string(kind))
	}
	given, _ := in["fields"].(map[string]any)
	fields := map[string]string{}
	for name := range given {
		fields[name] = args(given).str(name)
	}
	for _, f := range action.Fields(kind) { // some models put the fields beside the kind
		if v := in.str(f.Name); v != "" && fields[f.Name] == "" {
			fields[f.Name] = v
		}
	}
	return b.act(ctx, engine.Ask{Kind: kind, Fields: fields}, in)
}

func (b *toolbox) shell(ctx context.Context, in args) (string, error) {
	return b.act(ctx, engine.Ask{Kind: action.Command, Command: in.str("command")}, in)
}

// act asks the action engine for a step, waits until it has ended and says what
// came of it. The engine decides everything: this only passes it on.
func (b *toolbox) act(ctx context.Context, ask engine.Ask, in args) (string, error) {
	// No folder: a command of the agent cannot name files on this computer.
	ask.Actor, ask.Mode, ask.Job = action.Agent, b.mode, b.job
	if b.works {
		var err error
		if ask.Step, err = b.running(ctx); err != nil {
			return "", err
		}
	}
	p, err := b.e.Preview(ctx, ask)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", refuse("Rogue cannot run this: %v.", err)
	}
	note := ""
	if p.Answer == action.Refuse && p.Instead != nil {
		job, step := ask.Job, ask.Step
		ask, note = *p.Instead, "Rogue left out what is excluded.\n"
		ask.Job, ask.Step = job, step
	}
	if p, err = b.e.Propose(ctx, ask); errors.Is(err, engine.ErrHostNotAgreed) {
		return "", pause("the tools host of this workspace needs your yes first")
	} else if ctx.Err() != nil {
		return "", ctx.Err()
	} else if err != nil {
		return "", refuse("Rogue cannot run this: %v.", err)
	}
	b.action = p.ID
	switch p.Answer {
	case action.Refuse:
		if p.Reason == action.OnePerStep {
			return "", refuse("Rogue did not run this, because %s. End this step with finish_step first.", p.Reason)
		}
		return "", refuse("Rogue refused this: %s. Do not try the same in another form.", p.Reason)
	case action.Hold:
		return "", pause("%s", p.Reason)
	case action.Skip:
		return "", refuse("This was skipped and listed for the operator: %s. Do not try the same in another form.", p.Reason)
	case action.Suggest:
		return "This is now a suggestion. The operator decides whether to start it. You do not get its result in this answer.", nil
	}
	b.card(&Card{Proposal: p, Why: in.str("why"), Evidence: in.list("evidence")})
	defer b.card(nil)
	a, err := b.wait(ctx, p.ID)
	if err != nil {
		return "", err
	}
	if other := b.e.Replaced(p.ID); other != 0 {
		if a, err = b.wait(ctx, other); err != nil {
			return "", err
		}
		b.chose = true
		note += "The operator ran their own version instead: " + a.Command + "\n"
	}
	if a.State == casefile.StateFailed && a.Reason == engine.Missed {
		return "", pause("%s", a.Reason) // a person must look first
	}
	out, err := b.outcome(ctx, a)
	return note + out, err
}

// wait returns when an action has ended. If the work is stopped, the action is
// stopped with it.
func (b *toolbox) wait(ctx context.Context, id int64) (casefile.Action, error) {
	since := time.Now()
	a, err := b.e.Wait(ctx, id)
	if ctx.Err() == nil {
		ran := time.Duration(0) // a step that was denied never started
		if !a.StartedAt.IsZero() && a.EndedAt.After(a.StartedAt) {
			ran = a.EndedAt.Sub(a.StartedAt)
		}
		if b.mode != action.AutoMode { // nobody is waited for there, so all of it counts
			b.waited += max(0, time.Since(since)-ran)
		}
		return a, err
	}
	if errors.Is(context.Cause(ctx), ErrClosed) {
		return a, ctx.Err() // the engine knows what may go on without Rogue
	}
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := b.e.Cancel(end, id); err != nil && !errors.Is(err, casefile.ErrWrongState) {
		return a, errors.Join(ctx.Err(), err)
	}
	return a, ctx.Err()
}

func (b *toolbox) outcome(ctx context.Context, a casefile.Action) (string, error) {
	switch a.State {
	case casefile.StateDeclined:
		b.chose = true
		return "", refuse("The operator said no. Do not try the same in another form. Plan something else, or ask what they would like.")
	case casefile.StateRefused, casefile.StateHeld:
		return "", refuse("It did not run: %s.", a.Reason)
	}
	out := "It ended: " + strings.ReplaceAll(string(a.State), "_", " ") + "."
	if a.Reason != "" {
		out += " " + a.Reason + "."
	}
	made, err := b.e.Case().EvidenceOf(ctx, a.ID)
	if err != nil {
		return "", err
	}
	if len(made) == 0 {
		return out + " There was no output.", nil
	}
	for _, n := range made {
		id := casefile.Evidence{Number: n}.ID()
		content, err := b.e.Content(ctx, n)
		if err != nil {
			return "", err
		}
		b.quoted = append(b.quoted, n)
		if content.Facts != nil {
			out += "\n" + id + " says:\n" + b.facts(*content.Facts)
			continue
		}
		// Only the text itself says anything, so it is worth asking for now.
		got, err := b.getEvidence(ctx, args{"id": id})
		var no refused
		if errors.As(err, &no) {
			got = no.Error()
		} else if err != nil {
			return "", err
		}
		out += "\n" + id + ":\n" + got
	}
	return out, nil
}
