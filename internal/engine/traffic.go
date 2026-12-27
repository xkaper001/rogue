package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// ProxyRunner is a Runner that can carry the traffic proxy.
type ProxyRunner interface {
	Proxy(ctx context.Context, id string, st runner.Start) (runner.Way, error)
}

const (
	proxyPause = 30 * time.Second // before it tries again
	proxyRate  = TargetRate       // new connections a second, taken from what the workspace may send
	proxyTime  = 24 * time.Hour
	lookupsFor = time.Minute // how long the proxy goes by one name lookup
)

// traffic is the workspace's traffic proxy. It listens only while a server that
// needs it is on.
type traffic struct {
	starting sync.Mutex // held while a way is made

	mu      sync.Mutex
	proxy   *proxy.Proxy // nil while it is off
	way     runner.Way
	ending  chan struct{} // closed once the end of way was dealt with
	stopped bool          // a person stopped everything, so only a person starts it again
	retry   *time.Timer
	problem string
	log     *trafficLog
	known   map[string]*placed // by name. Empty again after each change of the scope
	blocks  string             // the excluded addresses that the gateway knows of
}

// placed is the scope with fresh addresses for one name.
type placed struct {
	ready chan struct{}
	at    time.Time
	scope scope.Context
	terms scope.Terms
	err   error
}

// openProxy makes sure that the proxy listens and that its traffic reaches the
// tools host. Without the gateway it never starts.
func (e *Engine) openProxy(ctx context.Context) (*proxy.Proxy, error) {
	p, err := e.listen()
	if err != nil {
		return nil, err
	}
	e.traffic.mu.Lock()
	e.traffic.stopped = false
	e.traffic.mu.Unlock()
	return p, e.mendProxy(ctx, true)
}

// listen starts the proxy on this computer, unless it is there. Nothing passes
// before mendProxy.
func (e *Engine) listen() (*proxy.Proxy, error) {
	t := &e.traffic
	if on, why := e.Gateway(); !on {
		return nil, errors.New("the traffic proxy needs the network gateway, which is not on: " + why)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.proxy == nil {
		p, err := proxy.Listen(proxy.Options{Listen: e.opts.ProxyListen, Check: e.mayPass, Report: e.passed})
		if err != nil {
			return nil, fmt.Errorf("starting the traffic proxy: %w", err)
		}
		t.proxy, t.log, t.known = p, newTrafficLog(e), map[string]*placed{}
	}
	return t.proxy, nil
}

// closeProxy stops it. Every connection through it ends.
func (e *Engine) closeProxy() {
	t := &e.traffic
	t.mu.Lock()
	p, way, log := t.proxy, t.way, t.log
	t.proxy, t.way, t.log, t.known, t.problem = nil, nil, nil, nil, ""
	if t.retry != nil {
		t.retry.Stop()
	}
	t.mu.Unlock()
	if p == nil {
		return
	}
	p.Close()
	if way != nil {
		_ = way.Close()
	}
	log.save()
	e.startNext() // there is more room now
}

// proxyShare is how much of the workspace's traffic is kept for the proxy.
func (e *Engine) proxyShare() int {
	e.traffic.mu.Lock()
	defer e.traffic.mu.Unlock()
	if e.traffic.proxy == nil {
		return 0
	}
	return proxyRate
}

// errLater says that the proxy starts by itself once something else is over.
type errLater struct{ error }

// mendProxy starts the helper on the tools host, unless it runs already. Only
// with launch does it also start a runner, which may ask for a password.
func (e *Engine) mendProxy(ctx context.Context, launch bool) error {
	t := &e.traffic
	t.starting.Lock()
	defer t.starting.Unlock()
	t.mu.Lock()
	p, way, ending, stopped := t.proxy, t.way, t.ending, t.stopped
	t.mu.Unlock()
	if p == nil || p.Up() || stopped {
		return nil
	}
	if way != nil { // it is on its way out
		select {
		case <-ending:
		case <-ctx.Done():
			return ctx.Err()
		}
		t.mu.Lock()
		stopped = t.stopped
		t.mu.Unlock()
		if stopped {
			return errors.New("everything was stopped on the tools host")
		}
	}
	err := e.newWay(ctx, p, launch)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.proxy != p {
		return err
	}
	t.problem = ""
	if err != nil {
		t.problem = err.Error()
	}
	if errors.As(err, new(errLater)) {
		e.tryAgain()
	}
	return err
}

// tryAgain mends the proxy in a while. The caller holds e.traffic.mu.
func (e *Engine) tryAgain() {
	if e.traffic.retry != nil {
		e.traffic.retry.Stop()
	}
	e.traffic.retry = time.AfterFunc(proxyPause, e.mendLater)
}

// mendLater does it in the background, once what it waited for is there.
func (e *Engine) mendLater() {
	if e.proxyShare() > 0 {
		e.background(func() { _ = e.mendProxy(e.ctx, false); e.emit(Event{}) }) // the page of the server says what is wrong
	}
}

// proxyWaits says why the helper cannot start now.
func (e *Engine) proxyWaits() error {
	if e.vpnHolds() {
		return errLater{errors.New("the VPN is not connected")}
	}
	if err := e.Connection(); err != nil {
		return fmt.Errorf("the connection to %s was lost: %w", e.toolsHost(), err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	sum := 0
	for _, j := range e.jobs {
		if j.running && !j.reading {
			sum += j.rate
		}
	}
	if sum+proxyRate > allRates {
		return errLater{errors.New("a scan uses all the traffic this workspace may send, so the traffic proxy starts once that has ended")}
	}
	return nil
}

func (e *Engine) newWay(ctx context.Context, p *proxy.Proxy, launch bool) error {
	if err := e.proxyWaits(); err != nil {
		return err
	}
	rev, err := e.c.CurrentScope(ctx)
	if err != nil {
		return err
	}
	now := e.opts.Now()
	endsAt, notNow := rev.Terms.Allowed(now)
	if notNow != nil {
		return errLater{notNow}
	}
	if !launch && !e.hasRunner() {
		return errors.New("nothing runs on the tools host, so the traffic proxy starts with the next request")
	}
	r, err := e.getRunner(ctx)
	if err != nil {
		return err
	}
	if on, why := r.Gateway(); !on {
		return errors.New("the traffic proxy needs the network gateway, which could not start: " + why)
	}
	carrier, ok := r.(ProxyRunner)
	if !ok {
		return errors.New("this tools host cannot carry the traffic proxy")
	}
	if e.vpnHolds() { // it may be coming back with a new runner
		if err := e.awaitVPN(ctx); err != nil {
			return err
		}
	}
	number := e.nextChange()
	at, err := e.placeAfresh(ctx, "")
	if err != nil {
		return err
	}
	st := runner.Start{TimeLimit: proxyTime, EndsAt: endsAt, Rate: proxyRate, Allow: &runner.Allow{Number: number, Scope: at.scope.Gateway()}}
	st.Allow.Scope.OnlyVPN = e.onlyVPN()
	if !endsAt.IsZero() {
		st.TimeLimit = min(proxyTime, max(endsAt.Sub(now), time.Second))
	}
	way, err := e.startWay(ctx, carrier, st)
	if err != nil {
		return err
	}
	t := &e.traffic
	t.mu.Lock()
	if t.proxy != p { // it was switched off meanwhile
		t.mu.Unlock()
		_ = way.Close()
		return errors.New("the traffic proxy was switched off")
	}
	t.way, t.ending, t.blocks = way, make(chan struct{}), excludedNow(st.Allow.Scope)
	ending := t.ending
	t.mu.Unlock()
	p.Use(way)
	go func() { e.followWay(p, way, ending, time.Now()) }()
	return nil
}

// hasRunner reports whether a runner is there already.
func (e *Engine) hasRunner() bool {
	e.launch.Lock()
	defer e.launch.Unlock()
	if e.runner == nil {
		return false
	}
	select {
	case <-e.runner.Gone():
		return false
	default:
		return true
	}
}

// startWay tries again for a moment, because the helper of a connection that was
// just lost may still be ending.
func (e *Engine) startWay(ctx context.Context, r ProxyRunner, st runner.Start) (runner.Way, error) {
	for try := 0; ; try++ {
		way, err := r.Proxy(ctx, "proxy-"+strings.ToLower(rand.Text()[:12]), st)
		var refused *runner.Error
		if err == nil || !errors.As(err, &refused) || refused.Code != "busy" || try == 10 {
			return way, err
		}
		select {
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// followWay waits until the helper has ended, and says why.
func (e *Engine) followWay(p *proxy.Proxy, way runner.Way, ending chan struct{}, began time.Time) {
	<-way.Done()
	end, err := way.End()
	t := &e.traffic
	reason := wayEnded(end, err)
	t.mu.Lock()
	wanted, log := t.proxy == p, t.log
	if wanted {
		t.way, t.problem, t.stopped = nil, reason, end.Reason == runner.Stopped
	}
	t.mu.Unlock()
	if wanted {
		p.Drop()
		for _, b := range end.Blocked {
			log.block(casefile.Blocked{Address: b.Address.String(), Protocol: b.Protocol, First: int(b.First), Last: int(b.Last)})
		}
	}
	close(ending)
	if !wanted || e.ctx.Err() != nil {
		return
	}
	e.emit(Event{Note: "the traffic proxy lost its connection: " + reason + ". Nothing passes through it until it is back"})
	switch {
	case err != nil, end.Reason == runner.Stopped, end.Reason == runner.NoVPN:
		// It comes back with the connection or the VPN, or when a person wants it.
	case end.Reason != runner.Cancelled && time.Since(began) < proxyPause: // not over and over
		t.mu.Lock()
		if t.proxy == p {
			e.tryAgain()
		}
		t.mu.Unlock()
	default:
		e.mendLater()
	}
}

func wayEnded(end runner.End, err error) string {
	switch {
	case errors.Is(err, runner.ErrAway):
		return "the connection to the tools host was lost"
	case err != nil:
		return err.Error()
	}
	switch end.Reason {
	case runner.NoGateway:
		return "the gateway stopped working"
	case runner.NoVPN:
		return "the VPN dropped"
	case runner.TimedOut:
		return "its time was over"
	case runner.Stopped:
		return "everything was stopped on the tools host"
	}
	return "its helper on the tools host ended"
}

// ProxyState is how the traffic proxy is doing.
type ProxyState struct {
	On      bool // a server that is on needs it
	Up      bool // its traffic reaches the tools host
	Problem string
	Open    int // connections
}

// ProxyState reports how the traffic proxy is doing. It asks nobody.
func (e *Engine) ProxyState() ProxyState {
	t := &e.traffic
	t.mu.Lock()
	p := t.proxy
	st := ProxyState{On: p != nil, Problem: t.problem}
	t.mu.Unlock()
	if p != nil {
		st.Up, st.Open = p.Up(), p.Open()
	}
	return st
}

// dropTraffic closes every connection, for example because the way out changes.
func (e *Engine) dropTraffic() {
	t := &e.traffic
	t.mu.Lock()
	p, way := t.proxy, t.way
	t.mu.Unlock()
	if p != nil {
		p.Drop()
	}
	if way != nil {
		_ = way.Close()
	}
}

func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
