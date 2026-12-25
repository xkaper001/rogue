package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/xkaper001/rogue/internal/action"
	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

func (a *app) runCommand() *cobra.Command {
	var sets []string
	var long strings.Builder
	long.WriteString("Run a built-in action:\n\n")
	for _, k := range action.Kinds() {
		var fields []string
		for _, f := range action.Fields(k)[1:] {
			fields = append(fields, f.Name)
		}
		fmt.Fprintf(&long, "  %-18s %s", k, action.Fields(k)[0].Label)
		if len(fields) > 0 {
			fmt.Fprintf(&long, " (--set %s=...)", strings.Join(fields, "=..., "))
		}
		long.WriteByte('\n')
	}
	long.WriteString("\nOr your own command, in quotes:\n\n  rogue run <workspace> command \"nmap -sV 10.0.0.5\"\n")
	cmd := &cobra.Command{
		Use: "run <workspace> <action> <target>", Short: "Run one action", Long: long.String(), Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ask := engine.Ask{Actor: action.Operator, Mode: action.Direct, Kind: action.Kind(strings.ReplaceAll(args[1], "-", "_"))}
			var err error
			if ask.Folder, err = os.Getwd(); err != nil {
				return err
			}
			switch {
			case ask.Kind == action.Command:
				if len(sets) > 0 {
					return errors.New("--set is only for built-in actions")
				}
				ask.Command = args[2]
			case ask.Kind.BuiltIn():
				ask.Fields = map[string]string{action.Fields(ask.Kind)[0].Name: args[2]}
				for _, s := range sets {
					name, value, ok := strings.Cut(s, "=")
					if !ok {
						return errors.New("write --set as name=value")
					}
					ask.Fields[name] = value
				}
			default:
				return fmt.Errorf("there is no action called %s. See: rogue run --help", args[1])
			}
			return a.run(cmd.Context(), args[0], ask)
		},
	}
	cmd.Flags().StringArrayVar(&sets, "set", nil, "set a field of a built-in action")
	return cmd
}

// watcher follows one action.
type watcher struct {
	a        *app
	live     bool // show output as it arrives
	mu       sync.Mutex
	out, err link.Screen
	saved    []string
	notes    []string
	facts    *casefile.Facts
}

func (w *watcher) event(ev engine.Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case ev.Text != "" && w.live && ev.Stream == runner.Stdout:
		w.out.Add(ev.Text)
	case ev.Text != "" && w.live:
		w.err.Add(ev.Text)
	case ev.Saved != "":
		w.saved = append(w.saved, ev.Saved)
	case ev.Facts != nil:
		w.facts = ev.Facts
	case ev.Note != "":
		w.notes = append(w.notes, ev.Note)
		w.a.say("Note: %s", link.Escape(ev.Note))
	case ev.State == casefile.StateRunning:
		w.a.say("Running. Press Ctrl-C to stop it.")
	}
}

// Result is what "rogue run --json" writes.
type Result struct {
	Action   int64           `json:"action"`
	Command  string          `json:"command"`
	State    casefile.State  `json:"state"`
	Reason   string          `json:"reason,omitempty"`
	Enforced bool            `json:"enforced"`
	Evidence []string        `json:"evidence"`
	Notes    []string        `json:"notes,omitempty"`
	Found    *casefile.Facts `json:"found,omitempty"`
}

func (a *app) run(ctx context.Context, workspace string, ask engine.Ask) (err error) {
	w := &watcher{a: a, live: ask.Kind == action.Command && !a.json, out: link.Screen{W: a.out}, err: link.Screen{W: a.err}}
	e, err := a.open(ctx, workspace, w.event)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, e.Close()) }()
	a.say("%s · %s", e.Case().Name(), enforcement(e.Gateway()))
	if err := a.allowUnprotected(ctx, e); err != nil {
		return err
	}
	if err := a.agreeHost(ctx, e); err != nil {
		return err
	}
	if err := a.connectVPN(ctx, e); err != nil {
		return err
	}
	p, err := e.Preview(ctx, ask)
	if err != nil {
		return err
	}
	if p.Answer != action.Refuse && len(p.Passwords) > 0 {
		if ask.Command, err = a.keepPasswords(ctx, e, ask.Command, p.Passwords); err != nil {
			return err
		}
	}
	if p, err = e.Propose(ctx, ask); err != nil {
		return err
	}
	saved, err := e.Case().Action(ctx, p.ID)
	if err != nil {
		return err
	}
	a.describe(saved.Command, p)
	if err := a.decide(ctx, e, p); err != nil {
		return err
	}
	done, err := e.Wait(ctx, p.ID)
	if ctx.Err() != nil {
		a.say("Stopping...")
		if err := e.Cancel(context.Background(), p.ID); err != nil && !errors.Is(err, casefile.ErrWrongState) {
			return err
		}
		done, err = e.Case().Action(context.Background(), p.ID)
	}
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	enforced, _ := e.Gateway()
	if a.json {
		err = a.print(Result{Enforced: enforced, Action: done.ID, Command: done.Command, State: done.State, Reason: done.Reason,
			Evidence: append([]string{}, w.saved...), Notes: w.notes, Found: w.facts})
	} else if w.facts != nil {
		a.facts(*w.facts)
	}
	if err != nil {
		return err
	}
	if len(w.saved) > 0 {
		a.say("Saved as %s.", strings.Join(w.saved, " and "))
	}
	if done.State != casefile.StateDone {
		if done.Reason == "" {
			return errors.New(string(done.State))
		}
		return fmt.Errorf("%s: %s", done.State, done.Reason)
	}
	return nil
}

// allowUnprotected asks, once for each workspace, whether tools may run without
// the gateway.
func (a *app) allowUnprotected(ctx context.Context, e *engine.Engine) error {
	on, why := e.Gateway()
	if on {
		return nil // if it does not start, nothing runs
	}
	allowed, err := e.Unprotected(ctx)
	if err != nil || allowed {
		return err
	}
	if !a.terminal {
		return fmt.Errorf("nobody has allowed tools to run without the gateway in this workspace. %w", errNobody)
	}
	a.say("The gateway that blocks everything outside your scope is not running: %s.", why)
	a.say("Without it Rogue only checks commands before they run, and it can misread one.")
	ok, err := a.yes(ctx, "Run tools in this workspace anyway?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("nothing was run")
	}
	return e.AllowUnprotected(ctx)
}

// agreeHost asks, once for each workspace, whether its tools may run on a remote
// host.
func (a *app) agreeHost(ctx context.Context, e *engine.Engine) error {
	question, err := e.HostQuestion(ctx)
	if err != nil || question == "" {
		return err
	}
	if !a.terminal {
		return fmt.Errorf("nobody has agreed to run the tools of this workspace on %s. %w", e.Remote().Name, errNobody)
	}
	a.say("%s", question)
	ok, err := a.yes(ctx, "Run the tools of this workspace on "+e.Remote().Name+"?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("nothing was run")
	}
	return e.AgreeHost(ctx)
}

func (a *app) describe(command string, p engine.Proposal) {
	a.say("\n  %s\n", link.Escape(command))
	for i, t := range p.Targets {
		if i == 10 {
			a.say("  and %d more", len(p.Targets)-i)
			break
		}
		line := "  " + link.Escape(t.Target.String()) + ": " + t.Verdict.String()
		if t.Verdict != scope.InScope {
			line += ", " + link.Escape(t.Reason)
		}
		a.say("%s", line)
	}
	if n := len(p.NotTested); n > 0 {
		a.say("  not tested: %d addresses the scope leaves out", n)
	}
	for _, s := range slices.Compact(p.Warnings) {
		a.say("  note: %s", link.Escape(s))
	}
}

// decide gets the answer an action waits for.
func (a *app) decide(ctx context.Context, e *engine.Engine, p engine.Proposal) error {
	if p.Answer != action.Ask && p.Answer != action.TypeHost {
		return nil
	}
	for _, s := range p.Reasons {
		a.say("  %s", link.Escape(s))
	}
	if !a.terminal {
		return e.Refuse(ctx, p.ID, "it needs an answer, and there is no terminal to ask in")
	}
	var questions []string
	if p.Answer == action.Ask && (len(p.Reasons) > 0 || p.Confirm == "") {
		questions = append(questions, "Run it anyway?")
	}
	if p.Confirm != "" {
		questions = append(questions, p.Confirm)
	}
	for _, q := range questions {
		ok, err := a.yes(ctx, q)
		if err != nil {
			return errors.Join(err, e.Cancel(context.WithoutCancel(ctx), p.ID))
		}
		if !ok {
			return e.Decline(ctx, p.ID)
		}
	}
	if p.Answer == action.Ask {
		return e.Approve(ctx, p.ID, "", len(questions) > 0)
	}
	names := link.Escape(strings.Join(p.Names, " "))
	typed, err := a.ask(ctx, fmt.Sprintf("This is outside your scope. To run it once, type %s:", names))
	if err != nil {
		return errors.Join(err, e.Cancel(context.WithoutCancel(ctx), p.ID))
	}
	if err := e.Approve(ctx, p.ID, typed, p.Confirm != ""); errors.Is(err, engine.ErrWrongHost) {
		return e.Decline(ctx, p.ID)
	} else if err != nil {
		return err
	}
	return nil
}

// keepPasswords offers to move typed passwords to the keychain.
func (a *app) keepPasswords(ctx context.Context, e *engine.Engine, command string, passwords []string) (string, error) {
	if !a.terminal {
		return command, nil // it runs, and the saved copy says [hidden]
	}
	a.say("This command has a password written in it. Your shell may have saved it in its history.")
	for _, p := range passwords {
		if !strings.Contains(command, p) {
			continue // Propose refuses this and says what to do
		}
		for {
			name, err := a.ask(ctx, "Name it to keep it in your keychain, or press enter to leave it:")
			if err != nil {
				return "", err
			}
			if name == "" {
				break
			}
			if err := e.AddKeychainCredential(ctx, name, p); err != nil {
				a.say("%s", link.Escape(err.Error()))
				continue
			}
			command = strings.ReplaceAll(command, p, redact.Placeholder(name))
			a.say("Next time, write %s instead.", redact.Placeholder(name))
			break
		}
	}
	return command, nil
}

// facts shows what was found.
func (a *app) facts(f casefile.Facts) {
	n := 0
	line := func(format string, args ...any) {
		n++
		fmt.Fprintf(a.out, format+"\n", args...)
	}
	for _, s := range f.Services {
		line("%s %d/%s %s %s", s.Host, s.Port, s.Protocol, s.State, strings.TrimSpace(link.Escape(s.Product+" "+s.Version)))
	}
	for _, p := range f.Pages {
		text := fmt.Sprintf("%d %s", p.Status, p.URL)
		if p.Redirect != "" {
			text += " -> " + p.Redirect
		}
		for _, s := range append([]string{p.Title}, p.Technologies...) {
			if s != "" {
				text += " · " + s
			}
		}
		line("%s", link.Escape(text))
	}
	for _, l := range f.Leads {
		line("%s, not confirmed: %s", l.Severity, link.Escape(l.Title))
	}
	for _, s := range f.Addresses {
		line("%s is at %s", link.Escape(s.Name), s.Address)
	}
	if len(f.Services)+len(f.Pages) == 0 {
		for _, s := range f.Assets {
			line("%s answered", link.Escape(s.Value))
		}
	}
	if n == 0 {
		line("Nothing was found.")
	}
}
