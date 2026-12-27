package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// mayPass says why a connection may not be made. The gateway is asked after this,
// not instead of it.
func (e *Engine) mayPass(ctx context.Context, to proxy.To) error {
	at, err := e.place(ctx, to.Host)
	if err != nil {
		return err
	}
	return e.allows(at.scope, at.terms, to)
}

func (e *Engine) allows(sc scope.Context, terms scope.Terms, to proxy.To) error {
	if on, why := e.Gateway(); !on {
		return errors.New("the network gateway is not on: " + why)
	}
	if e.vpnHolds() {
		return errors.New("the VPN is not connected")
	}
	if _, err := terms.Allowed(e.opts.Now()); err != nil {
		return err
	}
	if slices.ContainsFunc(loopback, func(r scope.Range) bool { return to.Addr.IsValid() && r.Contains(to.Addr) }) {
		return errors.New("this is the tools host's address for itself")
	}
	// Nobody can see here which page is asked for. So where only some pages may be
	// tested, or one may not, the whole website is refused.
	target := scope.Target{Web: true, Ports: []uint16{to.Port}, Host: to.Host}
	if to.Host == "" {
		target.Addrs = scope.Single(to.Addr)
	} else if to.Addr.IsValid() { // where the name really led
		sc.Lookups = maps.Clone(sc.Lookups)
		l := sc.Lookups[to.Host]
		l.Addrs, l.Stale = []netip.Addr{to.Addr}, false
		sc.Lookups[to.Host] = l
	}
	if d := sc.Check(target); d.Verdict != scope.InScope {
		return errors.New(d.Reason)
	}
	return nil
}

// place is the scope with the addresses of a name, which are asked for again
// after a while.
func (e *Engine) place(ctx context.Context, host string) (*placed, error) {
	t := &e.traffic
	t.mu.Lock()
	if t.known == nil {
		t.mu.Unlock()
		return nil, errors.New("the traffic proxy is off")
	}
	at := t.known[host]
	if at != nil && time.Since(at.at) < lookupsFor {
		t.mu.Unlock()
		select {
		case <-at.ready:
			return at, at.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if len(t.known) >= 1000 {
		clear(t.known)
	}
	at = &placed{ready: make(chan struct{}), at: time.Now()}
	t.known[host] = at
	t.mu.Unlock()
	number := e.nextChange()
	fresh, err := e.placeAfresh(ctx, host)
	if err == nil {
		err = e.tellNewBlocks(ctx, number, fresh.scope)
	}
	if err != nil {
		at.err = err
		t.mu.Lock()
		if t.known[host] == at { // the next one tries again
			delete(t.known, host)
		}
		t.mu.Unlock()
	} else {
		at.scope, at.terms = fresh.scope, fresh.terms
	}
	close(at.ready)
	return at, at.err
}

func (e *Engine) placeAfresh(ctx context.Context, host string) (placed, error) {
	rev, err := e.c.CurrentScope(ctx)
	if err != nil {
		return placed{}, err
	}
	last, err := e.c.LastLookups(ctx)
	if err != nil {
		return placed{}, err
	}
	var hosts []string
	if host != "" {
		hosts = []string{host}
	}
	lookups, fresh := lookUp(ctx, e.resolver(), rev.Entries, last, hosts)
	if err := ctx.Err(); err != nil {
		return placed{}, err
	}
	for name, l := range fresh {
		if err := e.c.SaveLookup(ctx, name, l); err != nil {
			return placed{}, err
		}
	}
	return placed{scope: scope.Context{Entries: rev.Entries, Lookups: lookups, ToolsHost: e.hostAddresses()}, terms: rev.Terms}, nil
}

// excludedNow is a list of what the gateway blocks, to compare with another.
func excludedNow(g scope.Gateway) string {
	var out []string
	for _, b := range g.Block {
		out = append(out, b.String())
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

// tellNewBlocks gives the gateway a new list when an excluded name has moved.
func (e *Engine) tellNewBlocks(ctx context.Context, number int64, sc scope.Context) error {
	pass := sc.Gateway()
	pass.OnlyVPN = e.onlyVPN()
	now := excludedNow(pass)
	t := &e.traffic
	t.mu.Lock()
	same := t.blocks == now
	t.mu.Unlock()
	if same {
		return nil
	}
	e.launch.Lock()
	r := e.runner
	e.launch.Unlock()
	if r == nil {
		return nil // nothing can pass
	}
	if err := r.Allow(ctx, runner.Allow{Number: number, Scope: pass}); err != nil {
		return err
	}
	t.mu.Lock()
	t.blocks = now
	t.mu.Unlock()
	return nil
}

// reviewTraffic closes the connections that a new scope no longer allows. It
// waits for nobody.
func (e *Engine) reviewTraffic(sc scope.Context, terms scope.Terms) {
	t := &e.traffic
	t.mu.Lock()
	p := t.proxy
	if p != nil {
		t.known = map[string]*placed{}
	}
	t.mu.Unlock()
	if p == nil {
		return
	}
	if n := p.Review(func(to proxy.To) error { return e.allows(sc, terms, to) }); n > 0 {
		e.emit(Event{Note: fmt.Sprintf("the scope changed, so %s through the traffic proxy ended", counted(n, "connection", "connections"))})
	}
}
