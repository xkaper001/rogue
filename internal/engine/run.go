package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/runner"
)

// startNext starts queued actions, in order, while there is room.
func (e *Engine) startNext() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	for _, id := range slices.Clone(e.queue) {
		if j := e.jobs[id]; j.reading {
			e.queue = slices.DeleteFunc(e.queue, func(q int64) bool { return q == id })
			e.begin(j)
		}
	}
	if e.cutOff() || e.vpnHolds() {
		return
	}
	busy, rate := 0, 0
	for _, j := range e.jobs {
		if j.waiting && len(e.queue) > 0 {
			// It may still run. Find out first, or too much could run at once.
			if !e.asking {
				e.asking = true
				e.background(e.askFirst)
			}
			return
		}
		if j.running && !j.reading {
			busy, rate = busy+1, rate+j.rate
		}
	}
	most := allRates - e.proxyShare()
	for len(e.queue) > 0 && busy < atOnce {
		j := e.jobs[e.queue[0]]
		j.rate = min(j.rate, most) // what the proxy keeps slows a large scan
		if rate+j.rate > most && rate > 0 {
			return // nothing overtakes it, or it might never start
		}
		e.queue = e.queue[1:]
		busy, rate = busy+1, rate+j.rate
		e.begin(j)
	}
}

// begin starts a job. The caller holds e.mu.
func (e *Engine) begin(j *job) {
	ctx, cancel := context.WithCancelCause(e.ctx)
	j.running, j.cancel = true, cancel
	e.wg.Go(func() {
		defer cancel(nil)
		e.run(ctx, j)
	})
}

// run takes one action from its last check to its saved result.
func (e *Engine) run(ctx context.Context, j *job) {
	end := e.ending(j)
	// stopped says how an action ends that never got to run a tool.
	stopped := func(err error) {
		switch cause := context.Cause(ctx); {
		case errors.Is(cause, errClosing):
			end(casefile.StateInterrupted, cause.Error())
		case cause != nil:
			end(casefile.StateCancelled, cause.Error())
		default:
			end(casefile.StateFailed, err.Error())
		}
	}
	c, err := e.check(ctx, j.ask)
	if err != nil {
		stopped(err)
		return
	}
	agreed := j.approved && c.seen() == j.seen
	switch {
	case c.Command != j.command:
		end(casefile.StateRefused, "a name now leads to another address, so the command changed. Start it again to see the new one")
		return
	case c.Answer == action.Run, agreed && (c.Answer == action.Ask || c.Answer == action.TypeHost):
	case c.Answer == action.Refuse:
		end(casefile.StateRefused, c.Reason)
		return
	case j.approved:
		end(casefile.StateRefused, "something changed after this was approved: "+c.Reason)
		return
	default:
		end(casefile.StateRefused, "this now needs an answer: "+c.Reason)
		return
	}
	e.mu.Lock()
	j.request = c.request
	e.mu.Unlock()

	values, err := e.credentials(ctx)
	if err != nil {
		stopped(err)
		return
	}
	if c.call != nil {
		e.runCall(ctx, j, c, redact.NewHider(e.withTokens(ctx, values)))
		return
	}
	st, err := e.startFor(c, values)
	if err != nil {
		stopped(err)
		return
	}
	e.mu.Lock()
	if j.rate > 0 { // some of it may be kept for the traffic proxy
		st.Rate = min(st.Rate, j.rate)
	}
	e.mu.Unlock()
	r, err := e.getRunner(ctx)
	if err != nil {
		stopped(err)
		return
	}
	if on, why := r.Gateway(); c.enforced && !on {
		// It was checked and shown as held to the scope. Nothing runs on less.
		end(casefile.StateRefused, "the gateway could not start, so nothing ran: "+why)
		return
	}
	if remote, ok := r.(RemoteRunner); ok && !remote.Up() {
		end(casefile.StateRefused, "there is no connection to "+e.remote.Name+" just now, and nothing new starts there without one")
		return
	}
	if e.vpnHolds() { // it may be coming back with a new runner
		if err := e.awaitVPN(ctx); err != nil {
			stopped(err)
			return
		}
	}
	hider := redact.NewHider(values)
	out, err := newCollector(e, j.id, hider)
	if err != nil {
		stopped(err)
		return
	}
	defer out.remove()
	if ctx.Err() != nil {
		stopped(ctx.Err())
		return
	}
	if err := e.c.MoveAction(context.Background(), "rogue", j.id, casefile.StateRunning, ""); err != nil {
		stopped(err)
		return
	}
	e.emit(Event{Action: j.id, State: casefile.StateRunning})

	lost := e.collect(ctx, j, r, out, hider, c.plan, func(id string, started func(runner.Tool)) (runner.End, error) {
		return r.Run(ctx, id, st, out.stdout, out.stderr, started)
	})
	if remote, ok := r.(RemoteRunner); ok && lost && e.await(j, remote) {
		out.remove()
		e.resume(ctx, j)
	}
}

// askFirst reaches the tools host to learn what became of the actions that wait
// for it, before anything new starts there.
func (e *Engine) askFirst() {
	_, err := e.getRunner(e.ctx)
	e.mu.Lock()
	e.asking = false
	stuck := false
	for _, j := range e.jobs {
		stuck = stuck || j.waiting
	}
	var queued []int64
	if stuck {
		queued = slices.Clone(e.queue)
	}
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return
	}
	for _, id := range queued {
		reason := "Rogue could not learn from the tools host what still runs there"
		if err != nil {
			reason = err.Error()
		}
		if err := e.finish(id, casefile.StateFailed, reason); err != nil {
			e.emit(Event{Action: id, Note: "the result could not be saved: " + err.Error()})
		}
	}
	e.startNext()
}

// ending returns what saves the last state of a job.
func (e *Engine) ending(j *job) func(casefile.State, string) {
	return func(state casefile.State, reason string) {
		if err := e.finish(j.id, state, reason); err != nil {
			e.emit(Event{Action: j.id, Note: "the result could not be saved: " + err.Error()})
		}
	}
}

// collect follows a tool until it ends, and saves what it did. It reports lost
// if the tool or its output may still be on a remote host. Nothing is saved then,
// because all of it is collected later.
func (e *Engine) collect(ctx context.Context, j *job, r Runner, out *collector, hider *redact.Hider, plan *action.Plan, follow func(id string, started func(runner.Tool)) (runner.End, error)) (lost bool) {
	end := e.ending(j)
	id := fmt.Sprintf("a-%d", j.id)
	var tool runner.Tool
	result, err := follow(id, func(t runner.Tool) { tool = t })
	_, remote := r.(RemoteRunner)
	if remote && (errors.Is(err, runner.ErrLeft) || errors.Is(err, runner.ErrGone)) {
		return e.letGo(j)
	}
	if tool.Path != "" {
		tool.Version = e.versions.of(e.ctx, r, tool)
		if err := e.c.SetTool(context.Background(), j.id, casefile.Tool{Path: tool.Path, Version: tool.Version, Hash: tool.SHA256}); err != nil {
			e.emit(Event{Action: j.id, Note: "the program that ran could not be recorded: " + err.Error()})
		}
	}
	if result.Reason == runner.NoGateway || result.Reason == runner.Stopped {
		e.dropRunner(r)
	}
	incomplete := err != nil || result.Reason != runner.Exited
	if errors.Is(err, runner.ErrIncomplete) {
		// Ask for it once more.
		switch againErr := out.again(e.ctx, r, id, result); {
		case againErr == nil:
			err, incomplete = nil, result.Reason != runner.Exited
		case remote && (errors.Is(againErr, runner.ErrAway) || errors.Is(againErr, runner.ErrGone) || e.ctx.Err() != nil):
			return e.letGo(j)
		}
	}
	number, saveErr := out.save(tool.Path != "", incomplete)
	if saveErr != nil {
		end(casefile.StateFailed, "the output could not be saved as evidence: "+saveErr.Error())
		return false
	}
	e.saveBlocked(context.Background(), j.id, result)
	e.read(context.Background(), j.id, number, plan, result, hider)
	if err == nil {
		_ = r.Delete(id)
	}
	out.remove() // before anyone hears that this has ended
	switch cause := context.Cause(ctx); {
	case errors.Is(err, runner.ErrGone):
		end(casefile.StateInterrupted, "the runner stopped before this finished")
	case errors.Is(err, runner.ErrAway):
		end(casefile.StateFailed, "the connection to the tools host broke before this started")
	case result.Reason == runner.Interrupted:
		end(casefile.StateInterrupted, "the tools host stopped it, for example by restarting. What arrived is saved, marked incomplete")
	case result.Reason == runner.Stopped:
		end(casefile.StateCancelled, "everything was stopped on the tools host")
	case result.Reason == runner.Alone:
		end(casefile.StateInterrupted, "there was no connection to Rogue for too long, so the tools host stopped it. What arrived is saved, marked incomplete")
	case errors.Is(cause, errClosing):
		end(casefile.StateInterrupted, cause.Error())
	case cause != nil && result.Reason != runner.Exited:
		end(casefile.StateCancelled, cause.Error())
	case errors.Is(err, runner.ErrIncomplete):
		end(casefile.StateFailed, "part of the output is missing. What arrived is saved, marked incomplete")
	case err != nil:
		end(casefile.StateFailed, err.Error())
	case result.Reason == runner.NoGateway:
		end(casefile.StateFailed, "the gateway stopped working, so this was stopped. What arrived is saved, marked incomplete")
	case result.Reason == runner.NoVPN:
		end(casefile.StateFailed, "the VPN dropped, so this was stopped. What arrived is saved, marked incomplete")
	case result.Reason == runner.TimedOut:
		end(casefile.StateFailed, "the time limit was reached. What arrived is saved, marked incomplete")
	case result.Reason == runner.TooMuch:
		end(casefile.StateFailed, "there was too much output. What arrived is saved, marked incomplete")
	case result.Reason != runner.Exited:
		end(casefile.StateFailed, "the tools host could not keep the output: "+result.Reason)
	case result.Exit != 0:
		end(casefile.StateFailed, fmt.Sprintf("the tool ended with code %d", result.Exit))
	default:
		end(casefile.StateDone, "")
	}
	return false
}

// letGo leaves an action in the case as running, for a later connection.
func (e *Engine) letGo(j *job) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	j.away = true
	return true
}

// startFor makes the message for the runner. The credentials go in as
// variables, never as part of the command.
func (e *Engine) startFor(c checked, values map[string]string) (runner.Start, error) {
	st := runner.Start{Unprotected: !c.enforced, TimeLimit: c.TimeLimit, Rate: c.rate, EndsAt: c.endsAt, Files: map[string][]byte{}}
	if e.remote != nil {
		away := e.opts.Away()
		st.Away, st.LetFinish = away.For, away.Forever
	}
	if c.enforced {
		st.Allow = &c.allow
	}
	for _, f := range c.files {
		if f.Name != filepath.Base(f.Name) || strings.HasPrefix(f.Name, ".") {
			return st, fmt.Errorf("copy %s to the folder you are in and name it without a path, because the tool runs as another user", f.Name)
		}
		st.Files[f.Name] = f.Content
	}
	if c.plan != nil {
		st.Argv = c.plan.Argv
		st.RawSockets = e.opts.OS == "linux" && st.Argv[0] == "nmap"
		return st, nil
	}
	script, env, err := redact.Fill(c.Command, values)
	if err != nil {
		return st, err
	}
	st.RawSockets = c.raw
	st.Argv, st.Env = []string{"bash", "--noprofile", "--norc", "-c", script}, env
	return st, nil
}

// versions remembers the version of each program, by its hash.
type versions struct{ sync.Map }

// of asks a program for its version, once for each copy of it.
func (known *versions) of(ctx context.Context, r Runner, tool runner.Tool) string {
	if v, ok := known.Load(tool.SHA256); ok {
		return v.(string)
	}
	argv := runner.VersionCommand(tool.Name)
	if argv == nil || ctx.Err() != nil {
		return ""
	}
	var out, errOut strings.Builder
	// A new name each time: a remote runner never runs the same one twice.
	id := "v-" + tool.Name + "-" + strings.ToLower(rand.Text())
	if _, err := r.Run(ctx, id, runner.Start{Argv: argv, Unprotected: true, TimeLimit: 10 * time.Second}, &out, &errOut, nil); err != nil {
		return ""
	}
	_ = r.Delete(id)
	for line := range strings.Lines(out.String() + "\n" + errOut.String()) {
		if line = strings.TrimSpace(line); line != "" {
			line = line[:min(200, len(line))]
			known.Store(tool.SHA256, line)
			return line
		}
	}
	return ""
}

// collector keeps the exact output in files, and shows a copy with credentials
// hidden.
type collector struct {
	e              *Engine
	action         int64
	files          map[string]*os.File
	shown          map[string]*redact.Stream
	stdout, stderr io.Writer
}

func newCollector(e *Engine, id int64, h *redact.Hider) (*collector, error) {
	c := &collector{e: e, action: id, files: map[string]*os.File{}, shown: map[string]*redact.Stream{}}
	writers := map[string]io.Writer{}
	for _, name := range []string{runner.Stdout, runner.Stderr} {
		f, err := os.CreateTemp(filepath.Join(e.c.Dir(), ".rogue"), outputPrefix+"*") // mode 600
		if err != nil {
			c.remove()
			return nil, err
		}
		c.files[name] = f
		c.shown[name] = h.Stream(eventWriter{e, id, name})
		writers[name] = io.MultiWriter(f, c.shown[name])
	}
	c.stdout, c.stderr = writers[runner.Stdout], writers[runner.Stderr]
	return c, nil
}

type eventWriter struct {
	e      *Engine
	action int64
	stream string
}

func (w eventWriter) Write(p []byte) (int, error) {
	w.e.emit(Event{Action: w.action, Stream: w.stream, Text: string(p)})
	return len(p), nil
}

func (c *collector) again(ctx context.Context, r Runner, id string, end runner.End) error {
	for name, f := range c.files {
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := r.Fetch(ctx, id, name, end.Output[name], f); err != nil {
			return err
		}
	}
	return nil
}

// save turns the output into evidence, and returns the number of the standard
// output. Standard output is always saved, even
// when empty, because "nothing was found" is a result too.
func (c *collector) save(ran, incomplete bool) (number int64, err error) {
	for _, name := range []string{runner.Stdout, runner.Stderr} {
		if err := c.shown[name].Close(); err != nil {
			return 0, err
		}
		f := c.files[name]
		size, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return 0, err
		}
		if size == 0 && (name == runner.Stderr || !ran) {
			continue
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return 0, err
		}
		ev, err := evidence.Save(context.Background(), c.e.c, "rogue", casefile.NewEvidence{
			Kind: casefile.Output, Action: c.action, Incomplete: incomplete, Sensitive: c.shown[name].Found(),
		}, f)
		if err != nil {
			return 0, err
		}
		if name == runner.Stdout {
			number = ev.Number
		}
		c.e.emit(Event{Action: c.action, Saved: ev.ID(), Stream: name})
	}
	return number, nil
}

func (c *collector) remove() {
	for _, f := range c.files {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}
}
