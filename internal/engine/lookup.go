// Package engine owns the open case and everything that runs for it.
package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// Resolver looks up the addresses of a name.
type Resolver interface {
	Lookup(ctx context.Context, name string) (scope.Lookup, error)
}

// lookupTime is how long one name may take.
var lookupTime = 5 * time.Second

const lookupsAtOnce = 16

// lookUp gets fresh addresses for the names a decision needs: the targets, every
// excluded name, and every name seen under an excluded wildcard. A name that
// cannot be looked up keeps its last known addresses, marked as old. The second
// result holds only fresh answers, to be saved.
func lookUp(ctx context.Context, r Resolver, entries []scope.Entry, last map[string]scope.Lookup, hosts []string) (all, fresh map[string]scope.Lookup) {
	all, fresh = map[string]scope.Lookup{}, map[string]scope.Lookup{}
	want := func(name string) {
		if host, err := scope.ParseHost(name); err == nil {
			all[host] = scope.Lookup{}
		}
	}
	for _, h := range hosts {
		want(h)
	}
	for _, e := range entries {
		if e.Rule != scope.Exclude {
			continue
		}
		if h := e.Host(); h != "" {
			want(h)
		}
		for name := range last {
			if e.Matches(name) {
				want(name)
			}
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, lookupsAtOnce)
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	for _, name := range names {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(ctx, lookupTime)
			defer cancel()
			l, err := r.Lookup(ctx, name)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || len(l.Addrs) == 0 {
				if old, ok := last[name]; ok {
					old.Stale = true
					all[name] = old
				}
				return
			}
			l.Stale = false
			all[name], fresh[name] = l, l
		})
	}
	wg.Wait()
	return all, fresh
}

// SystemResolver asks the name servers this computer is set up with.
type SystemResolver struct{}

// Lookup implements Resolver.
func (SystemResolver) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	// The dot at the end stops the system adding its own domain to the name.
	full := strings.TrimSuffix(name, ".") + "."
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", full)
	if err != nil {
		return scope.Lookup{}, err
	}
	var l scope.Lookup
	for _, a := range found {
		if a = a.Unmap().WithZone(""); !slices.Contains(l.Addrs, a) {
			l.Addrs = append(l.Addrs, a)
		}
	}
	slices.SortFunc(l.Addrs, netip.Addr.Compare)
	real, err := net.DefaultResolver.LookupCNAME(ctx, full)
	if err != nil {
		return scope.Lookup{}, errors.Join(errors.New("this name may point to another, but that could not be checked"), err)
	}
	if real = strings.ToLower(strings.TrimSuffix(real, ".")); real != strings.ToLower(strings.TrimSuffix(name, ".")) {
		l.Alias = real
	}
	return l, nil
}
