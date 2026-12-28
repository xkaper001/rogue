package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

const (
	atOnce       = 3   // actions running on one tools host
	allRates     = 300 // packets or requests a second, for the whole workspace
	commandLimit = 10 * time.Minute
)

// TargetRate is the same for each target.
const TargetRate = 50

// UnprotectedSetting is saved once the operator agrees to run tools without the
// gateway, where it cannot run.
const UnprotectedSetting = "run_without_gateway"

// Runner starts tools. See package runner.
type Runner interface {
	Run(ctx context.Context, id string, st runner.Start, stdout, stderr io.Writer, started func(runner.Tool)) (runner.End, error)
	Fetch(ctx context.Context, id, stream string, want runner.Sums, w io.Writer) error
	Delete(id string) error
	Inventory(ctx context.Context) ([]runner.Tool, error)
	Gone() <-chan struct{}
	Close() error
	// Gateway reports whether the gateway runs, and if not, why.
	Gateway() (on bool, why string)
	// Allow changes what may pass it, and returns once that holds.
	Allow(ctx context.Context, a runner.Allow) error
}

// Options are the parts of the world the engine depends on.
type Options struct {
	Resolver  Resolver
	Launch    func(context.Context) (Runner, error)
	Events    func(Event) // called for one event at a time. It must not call the engine
	Now       func() time.Time
	OS        string
	ToolsHost func() []netip.Addr
	Templates string // accepted nuclei templates
	NoGateway bool   // the tools host cannot run the gateway, which needs Linux
	// Host finds a remote tools host by the name in the workspace's settings.
	Host func(name string) (*Remote, error)
	Away func() Away
	// Servers are the MCP servers the operator added. Nil means none.
	Servers Servers
	// ProxyListen is where the traffic proxy listens. Tests use their own.
	ProxyListen func() (net.Listener, error)
}

// Event tells the screens and the command line what happened.
type Event struct {
	Action int64
	State  casefile.State // set when the state changed
	Reason string
	Stream string // set with Text, for output with credentials hidden
	Text   string
	Saved  string          // set when evidence was saved, such as E-014
	Facts  *casefile.Facts // what Rogue read in the output of a built-in action
	Note   string          // something the operator should know
}

// Engine is one open workspace.
type Engine struct {
	c    *casefile.Case
	opts Options
	ctx  context.Context
	stop context.CancelCauseFunc
	wg   sync.WaitGroup

	events sync.Mutex

	remote *Remote // nil if tools run on this computer

	launch sync.Mutex // held while the runner starts
	runner Runner
	// current is the same one, for whoever must not wait for a runner that starts.
	current atomic.Pointer[Runner]

	gate      sync.Mutex
	far       RemoteRunner // the runner on a remote host
	leaving   bool         // Rogue is closing
	addresses []netip.Addr // of a remote tools host
	noGate    string       // why the gateway cannot run, or empty
	changes   int64        // counts the lists of what may pass

	vpn        *vpnSaved // nil without a VPN
	wantVPN    bool      // the operator connected it
	vpnRunner  VPNRunner // who looks after it
	vpnNow     runner.VPNState
	vpnUser    string
	vpnRefused bool          // the server did not take the saved login
	vpnChanged chan struct{} // closed with the next change

	versions versions

	linking sync.Mutex
	links   map[string]*serverLink // the MCP servers this workspace talks to, by ID

	traffic traffic

	mu       sync.Mutex
	closed   bool
	jobs     map[int64]*job
	replaced map[int64]int64 // the agent's steps that the operator ran in their own way
	asked    map[int64]Ask   // calls that were suggested or skipped
	queue    []int64
	asking   bool // a look at the tools host is on its way
}

// job is an action the engine still has to finish.
type job struct {
	id       int64
	ask      Ask
	command  string // exactly what was shown
	seen     string // what the operator agreed to, if they were asked
	approved bool
	rate     int
	need     action.Answer // while it waits: Ask or TypeHost
	confirm  string        // a warning that needs its own yes
	names    []string      // what the operator may type to approve it once
	request  action.Request
	grant    action.Grant // what "always allow" would save, if always is set
	always   bool
	running  bool
	away     bool              // it stays in the case as running when Rogue closes
	waiting  bool              // it ran on a remote host, and waits for a runner that has it
	attach   chan RemoteRunner // for those: that runner
	unclear  bool              // nobody can tell yet what it reaches
	revision int64             // the scope it started with, if that was before Rogue opened
	cancel   context.CancelCauseFunc
	done     chan struct{}
	call     bool // it goes to an MCP server, from this computer
	reading  bool // and only reads there, so it waits for nothing
}

var (
	errClosing    = errors.New("closing Rogue stopped it")
	errByOperator = errors.New("the operator stopped it")
	errScope      = errors.New("the scope got smaller")
)

// Open opens a workspace and finishes what a crash interrupted.
func Open(ctx context.Context, dir string, opts Options) (*Engine, error) {
	c, err := casefile.Open(ctx, dir)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(evidence.Clean(ctx, c), removeOutput(dir)); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	e, err := connected(ctx, c, opts)
	if err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return e, nil
}

// connected makes the engine for the tools host that the workspace names.
func connected(ctx context.Context, c *casefile.Case, opts Options) (*Engine, error) {
	name, err := c.Setting(ctx, HostSetting)
	if err != nil {
		return nil, err
	}
	var remote *Remote
	if name != "" {
		err := errors.New("this program cannot reach other tools hosts")
		if opts.Host != nil {
			remote, err = opts.Host(name)
		}
		if err != nil { // the workspace still opens, so that another can be chosen
			none := func(context.Context, string, func(bool)) (RemoteRunner, error) { return nil, err }
			remote = &Remote{Name: name, Launch: none, Join: none}
		}
		opts.OS, opts.NoGateway = "linux", false
	}
	e := newEngine(c, opts)
	if remote != nil {
		e.remote, e.addresses = remote, remote.Addresses
	}
	if err := e.loadVPN(ctx); err != nil {
		return nil, err
	}
	return e, e.pickUp(ctx)
}

func newEngine(c *casefile.Case, opts Options) *Engine {
	if opts.Resolver == nil {
		opts.Resolver = SystemResolver{}
	}
	if opts.Launch == nil {
		opts.Launch = func(ctx context.Context) (Runner, error) { return runner.Launch(ctx) }
	}
	if opts.Away == nil {
		opts.Away = func() Away { return Away{} }
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.OS == "" {
		opts.OS = runtime.GOOS
	}
	_, noGate := opts.Gateway()
	if opts.ToolsHost == nil {
		opts.ToolsHost = runner.OwnAddresses
	}
	ctx, stop := context.WithCancelCause(context.Background())
	return &Engine{c: c, opts: opts, ctx: ctx, stop: stop, jobs: map[int64]*job{}, replaced: map[int64]int64{}, asked: map[int64]Ask{}, links: map[string]*serverLink{}, noGate: noGate, vpnChanged: make(chan struct{})}
}

const outputPrefix = "output-"

// removeOutput clears raw output that was still arriving when Rogue crashed.
func removeOutput(dir string) error {
	left, err := filepath.Glob(filepath.Join(dir, ".rogue", outputPrefix+"*"))
	errs := []error{err}
	for _, f := range left {
		errs = append(errs, os.Remove(f))
	}
	return errors.Join(errs...)
}

// Gateway reports whether the tools host can run the network gateway, and if
// not, why.
func (o Options) Gateway() (can bool, why string) {
	if o.NoGateway || cmp.Or(o.OS, runtime.GOOS) != "linux" {
		return false, "it needs Linux"
	}
	return true, ""
}

// Case gives read access to the records.
func (e *Engine) Case() *casefile.Case { return e.c }

func (e *Engine) emit(ev Event) {
	if e.opts.Events == nil {
		return
	}
	e.events.Lock()
	defer e.events.Unlock()
	e.opts.Events(ev)
}

// Close stops everything that runs, and waits until it has stopped. Tools on a
// remote host go on for a while. Their actions stay as they are, and the next
// Open takes them up.
func (e *Engine) Close() error {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.closeProxy()
	e.leave()
	e.stop(errClosing)
	e.wg.Wait()
	e.mu.Lock()
	var left []int64
	for id, j := range e.jobs {
		if !j.away {
			left = append(left, id)
		}
	}
	slices.Sort(left)
	e.mu.Unlock()
	var errs []error
	for _, id := range left {
		errs = append(errs, e.finish(id, casefile.StateInterrupted, "Rogue closed before this started"))
	}
	e.hangUp()
	e.launch.Lock()
	defer e.launch.Unlock()
	if e.runner != nil {
		errs = append(errs, e.runner.Close())
		e.use(nil)
	}
	return errors.Join(append(errs, e.c.Close())...)
}

// Working lists the actions that run or wait.
func (e *Engine) Working() []int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Sorted(maps.Keys(e.jobs))
}

// Wait returns once an action has ended, or needs an answer again.
func (e *Engine) Wait(ctx context.Context, id int64) (casefile.Action, error) {
	e.mu.Lock()
	j := e.jobs[id]
	e.mu.Unlock()
	if j != nil {
		select {
		case <-j.done:
		case <-ctx.Done():
			return casefile.Action{}, ctx.Err()
		}
	}
	return e.c.Action(ctx, id)
}

// use makes r the runner from now on. The caller holds e.launch.
func (e *Engine) use(r Runner) {
	if e.runner = r; r == nil {
		e.current.Store(nil)
		return
	}
	e.current.Store(&r)
}

// getRunner starts the runner the first time a tool is needed.
func (e *Engine) getRunner(ctx context.Context) (Runner, error) {
	e.launch.Lock()
	defer e.launch.Unlock()
	if e.runner != nil {
		select {
		case <-e.runner.Gone():
			_ = e.runner.Close()
			e.use(nil)
		default:
			return e.runner, nil
		}
	}
	var r Runner
	var err error
	if e.remote != nil {
		r, err = e.remote.Launch(ctx, e.workspace(), e.connection)
	} else {
		r, err = e.opts.Launch(ctx)
	}
	if err != nil {
		return nil, err
	}
	if err := e.take(r); err != nil {
		return nil, err
	}
	return r, nil
}

// dropRunner makes the next action start a new runner, because the gateway of
// this one is lost.
func (e *Engine) dropRunner(r Runner) {
	e.launch.Lock()
	defer e.launch.Unlock()
	if e.runner == r {
		_ = r.Close()
		e.use(nil)
		e.gate.Lock()
		e.far = nil
		e.gate.Unlock()
	}
}

func (e *Engine) setGateway(why string) {
	e.gate.Lock()
	defer e.gate.Unlock()
	e.noGate = why
}

// Gateway reports whether the network gateway holds tools to the scope, and if
// not, why. On Linux it says so before the first tool runs: if the gateway then
// does not start, nothing runs.
func (e *Engine) Gateway() (on bool, why string) {
	e.gate.Lock()
	defer e.gate.Unlock()
	return e.noGate == "", e.noGate
}

// nextChange numbers a list of what may pass. Take the number before reading
// the scope, so that a list with a higher number is never older.
func (e *Engine) nextChange() int64 {
	e.gate.Lock()
	defer e.gate.Unlock()
	e.changes++
	return e.changes
}

// Inventory lists the tools on a tools host, with their versions.
func Inventory(ctx context.Context, r Runner) ([]runner.Tool, error) {
	tools, err := r.Inventory(ctx)
	if err != nil {
		return nil, err
	}
	var known versions
	for i := range tools {
		tools[i].Version = known.of(ctx, r, tools[i])
	}
	return tools, ctx.Err()
}

// Lookup finds the addresses of a name, for the operator to confirm.
func (o Options) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	if o.Resolver == nil {
		o.Resolver = SystemResolver{}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTime)
	defer cancel()
	return o.Resolver.Lookup(ctx, name)
}

// Unprotected reports whether the operator allowed running tools without the
// gateway in this workspace.
func (e *Engine) Unprotected(ctx context.Context) (bool, error) {
	v, err := e.c.Setting(ctx, UnprotectedSetting)
	return v == "yes", err
}

// AllowUnprotected saves that the operator allowed it.
func (e *Engine) AllowUnprotected(ctx context.Context) error {
	return e.c.SetSetting(ctx, string(operator), UnprotectedSetting, "yes")
}

// SaveScope adds a scope revision and gives it to the gateway. Then it stops
// every running action that the new scope no longer allows, and returns once
// they have stopped.
func (e *Engine) SaveScope(ctx context.Context, r casefile.Revision) (number int64, stopped []int64, err error) {
	if number, err = e.c.SaveScope(ctx, string(operator), r); err != nil {
		return 0, nil, err
	}
	last, err := e.c.LastLookups(ctx)
	if err != nil {
		return number, nil, err
	}
	now := scope.Context{Entries: r.Entries, Lookups: last, ToolsHost: e.hostAddresses()}
	e.reviewTraffic(now, r.Terms)
	gateErr := e.tighten(ctx, &now)
	e.reviewTraffic(now, r.Terms) // an excluded name may be at an address that is open
	if e.remote != nil && errors.Is(gateErr, runner.ErrGone) {
		gateErr = nil // its tools ended with it, and the next one gets this scope first
	}
	away, there := errors.Is(gateErr, runner.ErrAway), false
	if gateErr != nil && !away {
		e.dropTraffic()
	}
	_, notNow := r.Terms.Allowed(e.opts.Now())
	var wait []*job
	e.mu.Lock()
	for _, j := range e.jobs {
		if !j.running || j.reading {
			continue // it is checked again before it starts, or it reaches no target
		}
		there = there || !j.call
		// Nobody can say what an unclear call reaches, so it ends with any change.
		worse := j.call && j.request.Verdict == scope.Unclear || notNow != nil || gateErr != nil && !away || j.unclear
		for _, t := range j.request.Targets {
			worse = worse || now.Check(t).Verdict > j.request.Verdict
		}
		if worse {
			j.cancel(errScope)
			if (!away || j.call) && !j.waiting {
				wait = append(wait, j)
			}
		}
	}
	e.mu.Unlock()
	for _, j := range wait {
		select {
		case <-j.done:
			stopped = append(stopped, j.id)
		case <-ctx.Done():
			return number, stopped, fmt.Errorf("some actions have not confirmed that they stopped: %w", ctx.Err())
		}
	}
	slices.Sort(stopped)
	e.mendLater() // the testing hours may have changed
	if away && !there {
		return number, stopped, nil // the gateway gets it before anything starts
	}
	if away {
		return number, stopped, fmt.Errorf("the new scope is saved, but there is no connection to %s, so its firewall and the tools that run there still use the old one. They get the new one as soon as Rogue is connected. To stop them now, from any computer that can sign in there: %s", e.remote.Name, e.remote.Stop)
	}
	if gateErr != nil {
		return number, stopped, fmt.Errorf("the gateway did not take the new scope, so everything was stopped: %w", gateErr)
	}
	return number, stopped, nil
}

// tighten gives a new scope to a gateway that is already running. A newly
// excluded name is looked up first, so that its addresses are blocked too.
func (e *Engine) tighten(ctx context.Context, sc *scope.Context) error {
	e.launch.Lock()
	r := e.runner
	e.launch.Unlock()
	if on, _ := e.Gateway(); r == nil || !on {
		if e.waitingFor() { // tools from before, on a host Rogue has not reached yet
			return runner.ErrAway
		}
		return nil
	}
	return e.allow(ctx, r, sc)
}

// allow gives a scope to a gateway.
func (e *Engine) allow(ctx context.Context, r Runner, sc *scope.Context) error {
	number := e.nextChange()
	found, fresh := lookUp(ctx, e.resolver(), sc.Entries, sc.Lookups, nil)
	for name, l := range fresh {
		if err := e.c.SaveLookup(ctx, name, l); err != nil {
			return err
		}
	}
	all := maps.Clone(sc.Lookups)
	if all == nil {
		all = map[string]scope.Lookup{}
	}
	maps.Copy(all, found)
	sc.Lookups = all
	pass := sc.Gateway()
	pass.OnlyVPN = e.onlyVPN()
	return r.Allow(ctx, runner.Allow{Number: number, Scope: pass})
}

// Cancel stops an action and returns once it has stopped.
func (e *Engine) Cancel(ctx context.Context, id int64) error {
	return e.drop(ctx, id, casefile.StateCancelled, errByOperator.Error())
}

// Refuse ends an action that nobody can answer for.
func (e *Engine) Refuse(ctx context.Context, id int64, reason string) error {
	return e.drop(ctx, id, casefile.StateRefused, reason)
}

func (e *Engine) drop(ctx context.Context, id int64, state casefile.State, reason string) error {
	e.mu.Lock()
	j := e.jobs[id]
	if j == nil {
		e.mu.Unlock()
		return casefile.ErrWrongState
	}
	if j.running {
		if err := e.connectedNow(j); err != nil {
			e.mu.Unlock()
			return err
		}
		j.cancel(errByOperator)
		e.mu.Unlock()
		select {
		case <-j.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// Marked as running, so that nothing else starts or answers it meanwhile.
	j.running, j.cancel = true, func(error) {}
	e.queue = slices.DeleteFunc(e.queue, func(q int64) bool { return q == id })
	e.mu.Unlock()
	return e.finish(id, state, reason)
}

// finish saves the last state of an action and lets the next one start.
func (e *Engine) finish(id int64, state casefile.State, reason string) error {
	// Not the caller's context: the result must be saved even while closing.
	err := e.c.MoveAction(context.Background(), "rogue", id, state, reason)
	e.mu.Lock()
	if j := e.jobs[id]; j != nil {
		delete(e.jobs, id)
		close(j.done)
	}
	e.queue = slices.DeleteFunc(e.queue, func(q int64) bool { return q == id })
	e.mu.Unlock()
	e.emit(Event{Action: id, State: state, Reason: reason})
	e.startNext()
	e.mendLater() // it may have waited for room
	return err
}
