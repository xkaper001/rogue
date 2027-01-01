package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// Remote is a tools host that is not this computer. Its runner stays for a while
// when Rogue is away, and so do the tools it runs.
type Remote struct {
	Name      string
	Stop      string       // the command that stops everything there, from anywhere
	Addresses []netip.Addr // its own, as far as known before the first connection
	// Launch makes sure the workspace's runner is up. It may ask for passwords, if
	// the context says how.
	Launch func(ctx context.Context, workspace string, changed func(up bool)) (RemoteRunner, error)
	// Join reaches a runner that is already up, and asks for nothing.
	Join func(ctx context.Context, workspace string, changed func(up bool)) (RemoteRunner, error)
}

// RemoteRunner is a Runner that can be away for a while.
type RemoteRunner interface {
	Runner
	VPNRunner
	Up() bool
	// Trouble says why there is no connection.
	Trouble() error
	Addresses() []netip.Addr
	Known(ctx context.Context) ([]runner.Finished, error)
	// Resume waits for an action that was started earlier.
	Resume(ctx context.Context, id string, stdout, stderr io.Writer, started func(runner.Tool)) (runner.End, error)
}

// HostSetting is the workspace's setting that names its tools host. Empty means
// this computer.
const HostSetting = "tools_host"

// agreedSetting names the host the operator agreed to run this workspace on.
const agreedSetting = "tools_host_agreed"

// ErrHostNotAgreed means HostQuestion was not answered with yes.
var ErrHostNotAgreed = errors.New("nobody has agreed yet to run the tools of this workspace on its tools host")

// HostQuestion is what the operator must know before the first tool runs on a
// remote host, or nothing if they know it already.
func (e *Engine) HostQuestion(ctx context.Context) (string, error) {
	if e.remote == nil {
		return "", nil
	}
	agreed, err := e.c.Setting(ctx, agreedSetting)
	if err != nil || agreed == e.remote.Name {
		return "", err
	}
	rev, err := e.c.CurrentScope(ctx)
	if err != nil && !errors.Is(err, casefile.ErrNoScope) {
		return "", err
	}
	text := "Your commands and what they print pass through " + e.remote.Name + ", and stay there until they are copied here. The case and your AI key are never sent."
	if rev.Terms.Permission == scope.Client {
		text += " This is client work: the client may need to agree to that."
	}
	return text, nil
}

// AgreeHost saves the yes to HostQuestion.
func (e *Engine) AgreeHost(ctx context.Context) error {
	return e.c.SetSetting(ctx, string(operator), agreedSetting, e.toolsHost())
}

// UseHost changes where tools run from the next time the workspace is opened.
// Empty means this computer.
func (e *Engine) UseHost(ctx context.Context, name string) error {
	if len(e.Working()) > 0 {
		return errors.New("wait until nothing is working, or stop it first")
	}
	return e.c.SetSetting(ctx, string(operator), HostSetting, name)
}

const defaultAway = 30 * time.Minute

// Away is how long a tool on a remote host goes on without Rogue.
type Away struct {
	For     time.Duration // 0 for the usual time
	Forever bool          // let it finish
}

func (a Away) String() string {
	if a.Forever {
		return "until it ends"
	}
	d := a.For
	if d == 0 {
		d = defaultAway
	}
	if d == time.Minute {
		return "for up to a minute"
	}
	return fmt.Sprintf("for up to %d minutes", int(d.Minutes()))
}

// toolsHost names where tools of this workspace run.
func (e *Engine) toolsHost() string {
	if e.remote == nil {
		return casefile.ThisComputer
	}
	return e.remote.Name
}

// Remote is the workspace's tools host, or nil for this computer.
func (e *Engine) Remote() *Remote { return e.remote }

// Connection reports whether the runner of a remote host answers just now. It
// is nil if it does, or if nothing was started yet.
func (e *Engine) Connection() error {
	r := e.remoteRunner()
	if r == nil || r.Up() {
		return nil
	}
	if err := r.Trouble(); err != nil {
		return err
	}
	return runner.ErrAway
}

func (e *Engine) remoteRunner() RemoteRunner {
	e.gate.Lock()
	defer e.gate.Unlock()
	return e.far
}

// background runs f unless Rogue is closing.
func (e *Engine) background(f func()) {
	e.gate.Lock()
	defer e.gate.Unlock()
	if !e.leaving {
		e.wg.Go(f)
	}
}

// leave lets go of a remote host, before anything is told to stop, so that the
// tools there go on.
func (e *Engine) leave() {
	e.gate.Lock()
	e.leaving = true
	r := e.far
	e.gate.Unlock()
	if r != nil {
		_ = r.Close()
	}
}

// hostAddresses lists the tools host's own addresses. They are blocked unless the operator adds one on its own.
func (e *Engine) hostAddresses() []netip.Addr {
	if e.remote == nil {
		return e.opts.ToolsHost()
	}
	e.gate.Lock()
	defer e.gate.Unlock()
	return e.addresses
}

// pickUp takes up the actions that were running on a remote host when Rogue was
// closed.
func (e *Engine) pickUp(ctx context.Context) error {
	running, err := e.c.Running(ctx)
	if err != nil {
		return err
	}
	pending := false
	for _, a := range running {
		if a.ToolsHost != e.toolsHost() {
			if err := e.c.MoveAction(ctx, "rogue", a.ID, casefile.StateInterrupted, "it ran on "+a.ToolsHost+", which this workspace does not use any more"); err != nil {
				return err
			}
			continue
		}
		pending = true
		// Until it is known what it reaches, a new scope stops it, and nothing
		// starts next to it.
		mode := action.ByHand
		if a.Actor == string(action.Agent) { // only to hear what the scope says now
			mode = action.PlanMode
		}
		j := &job{id: a.ID, running: true, away: true, waiting: true, unclear: true, rate: allRates, revision: a.ScopeRevision,
			done: make(chan struct{}), attach: make(chan RemoteRunner, 1),
			ask: Ask{Actor: action.Actor(a.Actor), Mode: mode, Kind: action.Kind(a.Kind), Fields: a.Fields, Command: a.Command}}
		var run context.Context
		run, j.cancel = context.WithCancelCause(e.ctx)
		e.jobs[a.ID] = j
		e.background(func() {
			defer j.cancel(nil)
			e.reviewed(run, j)
			e.resume(run, j)
		})
	}
	if !pending {
		return nil
	}
	e.background(func() {
		r, err := e.remote.Join(e.ctx, e.workspace(), e.connection)
		if err != nil {
			if e.ctx.Err() == nil {
				e.emit(Event{Note: "tools that Rogue started on " + e.remote.Name + " may still run there, or have output to collect. Rogue could not look by itself: " + err.Error()})
			}
			return
		}
		e.launch.Lock()
		defer e.launch.Unlock()
		if e.runner != nil { // another way was faster
			_ = r.Close()
			return
		}
		_ = e.take(r)
	})
	return nil
}

// reviewed works out what a tool from before reaches, and stops it if the scope
// changed and no longer allows it.
func (e *Engine) reviewed(ctx context.Context, j *job) {
	c, err := e.check(ctx, j.ask)
	if err != nil {
		return // it stays unclear
	}
	rev, err := e.c.CurrentScope(ctx)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	j.request, j.rate, j.unclear = c.request, c.rate, false
	if c.request.Verdict == scope.Refused || rev.Number != j.revision && c.request.Verdict != scope.InScope {
		j.cancel(errScope)
	}
}

// workspace is the name the runner knows this workspace by.
func (e *Engine) workspace() string { return strings.ToLower(e.c.ID()) }

// take starts using a runner. The caller holds e.launch.
func (e *Engine) take(r Runner) error {
	remote, far := r.(RemoteRunner)
	e.gate.Lock()
	if far && e.leaving {
		e.gate.Unlock()
		_ = r.Close()
		return errClosing
	}
	if far {
		e.far = remote
		if a := remote.Addresses(); len(a) > 0 {
			e.addresses = a
		}
	}
	e.gate.Unlock()
	e.use(r)
	e.watchVPN(r)
	if on, why := r.Gateway(); !on {
		e.setGateway(why)
	} else if !e.opts.NoGateway {
		e.setGateway("")
	}
	if n, ok := r.(interface{ Note() string }); ok && n.Note() != "" {
		e.emit(Event{Note: n.Note()})
	}
	if far {
		e.reconcile(remote)
		// The scope may have changed since this runner last heard of it.
		e.background(func() { e.refresh(remote) })
	}
	return nil
}

// reconcile compares what the runner has with what the case waits for. The
// caller holds e.launch.
func (e *Engine) reconcile(r RemoteRunner) {
	ctx, cancel := context.WithTimeout(e.ctx, time.Minute)
	defer cancel()
	known, err := r.Known(ctx)
	if err != nil {
		if e.ctx.Err() == nil && !errors.Is(err, runner.ErrAway) { // it is asked again once connected
			e.emit(Event{Note: "Rogue could not ask " + e.remote.Name + " what it ran: " + err.Error()})
		}
		return
	}
	var lost []int64
	e.mu.Lock()
	has := map[int64]bool{}
	var strangers []string
	for _, k := range known {
		number, isAction := strings.CutPrefix(k.Action, "a-")
		id, err := strconv.ParseInt(number, 10, 64)
		switch {
		case isAction && err == nil && e.jobs[id] != nil:
			has[id] = true
		case k.End != nil:
			_ = r.Delete(k.Action) // it is saved already, or it was only a version
		default:
			strangers = append(strangers, k.Action)
		}
	}
	for id, j := range e.jobs {
		if !j.waiting {
			continue
		}
		if !has[id] {
			lost = append(lost, id)
			continue
		}
		j.waiting = false
		j.attach <- r // it has room: a job gets one at a time
	}
	e.mu.Unlock()
	for _, id := range lost {
		if err := e.finish(id, casefile.StateInterrupted, e.remote.Name+" no longer has this. It may have been set up again"); err != nil {
			e.emit(Event{Action: id, Note: err.Error()})
		}
	}
	for _, id := range strangers {
		// The case does not know that this runs, so nobody watches it.
		e.background(func() {
			ctx, cancel := context.WithCancel(e.ctx)
			cancel()
			if _, err := r.Resume(ctx, id, io.Discard, io.Discard, nil); err == nil {
				_ = r.Delete(id)
				e.emit(Event{Note: "a tool that this workspace did not know about was running on " + e.remote.Name + ", and was stopped"})
			}
		})
	}
}

// connection hears from a remote runner when its connection is lost or back.
func (e *Engine) connection(up bool) {
	if !up {
		e.emit(Event{Note: "there is no connection to " + e.remote.Name + ". What runs there goes on " + e.opts.Away().String() + ", and Rogue keeps trying to reconnect. To stop it from another computer: " + e.remote.Stop})
		return
	}
	e.emit(Event{Note: "connected to " + e.remote.Name + " again"})
	if r := e.remoteRunner(); r != nil {
		e.background(func() { // the connection waits for this to return
			e.refresh(r)
			e.launch.Lock()
			defer e.launch.Unlock()
			if e.runner == Runner(r) && e.waitingFor() {
				e.reconcile(r)
			}
			e.startNext()
			e.mendLater()
		})
	}
}

// cutOff reports whether the connection is lost and may come back by itself.
// Nothing new starts until then.
func (e *Engine) cutOff() bool {
	r := e.remoteRunner()
	if r == nil || r.Up() {
		return false
	}
	select {
	case <-r.Gone():
		return false // a new one can be started
	default:
		return true
	}
}

// refresh gives the newest scope to the gateway of a runner that was away.
func (e *Engine) refresh(r RemoteRunner) {
	if on, _ := r.Gateway(); !on {
		return
	}
	err := e.sendScope(r)
	if err == nil || errors.Is(err, runner.ErrAway) || errors.Is(err, runner.ErrGone) || e.ctx.Err() != nil {
		return // it is sent again with the next connection
	}
	e.emit(Event{Note: "the gateway did not take the newest scope, so everything was stopped: " + err.Error()})
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, j := range e.jobs {
		if j.running {
			j.cancel(errScope)
		}
	}
	e.background(e.dropTraffic)
}

func (e *Engine) sendScope(r Runner) error {
	ctx, cancel := context.WithTimeout(e.ctx, time.Minute)
	defer cancel()
	rev, err := e.c.CurrentScope(ctx)
	if errors.Is(err, casefile.ErrNoScope) {
		return nil
	} else if err != nil {
		return err
	}
	last, err := e.c.LastLookups(ctx)
	if err != nil {
		return err
	}
	sc := scope.Context{Entries: rev.Entries, Lookups: last, ToolsHost: e.hostAddresses()}
	return e.allow(ctx, r, &sc)
}

// resume collects from a tool that was started earlier, once there is a runner
// that has it.
func (e *Engine) resume(ctx context.Context, j *job) {
	var plan *action.Plan
	if j.ask.Kind != action.Command {
		plan = &action.Plan{Kind: j.ask.Kind, Fields: j.ask.Fields}
	}
	for {
		var r RemoteRunner
		select {
		case r = <-j.attach:
		case <-e.ctx.Done(): // it stays as it is, for the next time
			return
		case <-j.done: // the host no longer has it
			return
		}
		values, err := e.credentials(context.Background())
		if err != nil {
			e.emit(Event{Action: j.id, Note: "a credential could not be read, so it may show in the output: " + err.Error()})
		}
		hider := redact.NewHider(values)
		out, err := newCollector(e, j.id, hider)
		if err != nil {
			e.emit(Event{Action: j.id, Note: "the output could not be collected, and stays on " + e.remote.Name + ": " + err.Error()})
			return
		}
		lost := e.collect(ctx, j, r, out, hider, plan, func(id string, started func(runner.Tool)) (runner.End, error) {
			return r.Resume(ctx, id, out.stdout, out.stderr, started)
		})
		out.remove()
		if !lost || !e.await(j, r) {
			return
		}
	}
}

// await makes an action wait for a runner that has it, because this one was
// lost. It says no if Rogue is closing.
func (e *Engine) await(j *job, r RemoteRunner) bool {
	e.mu.Lock()
	j.away, j.waiting = true, true
	if j.attach == nil {
		j.attach = make(chan RemoteRunner, 1)
	}
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return false
	}
	e.launch.Lock()
	defer e.launch.Unlock()
	select {
	case <-r.Gone():
	default:
		e.reconcile(r) // it is still there: the connection only broke
		return true
	}
	if now, ok := e.runner.(RemoteRunner); ok && now != r {
		e.reconcile(now) // another action was faster
		return true
	}
	e.emit(Event{Action: j.id, Note: "the runner on " + e.remote.Name + " has ended, and stopped what still ran. What it saved is there, and is collected the next time a tool starts"})
	return true
}

// Leaving lists the actions that go on when Rogue closes, because they run on a
// remote host. Those that wait for a connection are not in it: nobody knows.
func (e *Engine) Leaving() []int64 {
	if e.remote == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []int64
	for id, j := range e.jobs {
		if j.running && !j.waiting && !j.call {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// connectedNow says why a tool on a remote host cannot be stopped just now. The
// caller holds e.mu.
func (e *Engine) connectedNow(j *job) error {
	if e.remote == nil || j.call {
		return nil
	}
	if r := e.remoteRunner(); !j.waiting && (r == nil || r.Up()) {
		return nil
	}
	return fmt.Errorf("there is no connection to %s, so Rogue cannot stop this from here. From any computer that can sign in there: %s", e.remote.Name, e.remote.Stop)
}

// waitingFor reports whether actions wait for a runner that has them.
func (e *Engine) waitingFor() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, j := range e.jobs {
		if j.waiting {
			return true
		}
	}
	return false
}
