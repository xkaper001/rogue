package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

type fakeDNS struct {
	mu    sync.Mutex
	asked []string
	names map[string]scope.Lookup
	hang  bool
}

func (f *fakeDNS) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	f.mu.Lock()
	f.asked = append(f.asked, name)
	l, ok := f.names[name]
	f.mu.Unlock()
	if f.hang {
		<-ctx.Done()
		return scope.Lookup{}, ctx.Err()
	}
	if !ok {
		return scope.Lookup{}, errors.New("no such name")
	}
	return l, nil
}

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func entries(t *testing.T, texts ...string) (out []scope.Entry) {
	t.Helper()
	for _, s := range texts {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func TestLookupsBeforeARun(t *testing.T) {
	dns := &fakeDNS{names: map[string]scope.Lookup{
		"hr.acme.test":  {Addrs: addrs("10.0.0.9")},
		"app.acme.test": {Addrs: addrs("10.0.0.5"), Alias: "cdn.test"},
		"b.secret.test": {Addrs: addrs("10.0.0.7")},
	}}
	last := map[string]scope.Lookup{
		"hr.acme.test":  {Addrs: addrs("10.0.0.1"), Stale: true},
		"old.acme.test": {Addrs: addrs("10.0.0.8"), Stale: true},
		"a.secret.test": {Addrs: addrs("10.0.0.6"), Stale: true},
		"b.secret.test": {Addrs: addrs("10.0.0.6"), Stale: true},
		"other.test":    {Addrs: addrs("10.0.0.4"), Stale: true},
	}
	in := entries(t, "10.0.0.0/24", "!hr.acme.test", "!old.acme.test", "!*.secret.test", "!https://pay.acme.test/x", "unused.test")
	got, fresh := lookUp(context.Background(), dns, in, last, []string{"App.acme.test"})

	for name, want := range map[string]scope.Lookup{
		"hr.acme.test":  {Addrs: addrs("10.0.0.9")},              // fresh beats old
		"old.acme.test": {Addrs: addrs("10.0.0.8"), Stale: true}, // failed, so the old one counts
		"a.secret.test": {Addrs: addrs("10.0.0.6"), Stale: true}, // seen under an excluded wildcard
		"b.secret.test": {Addrs: addrs("10.0.0.7")},
		"pay.acme.test": {},
		"app.acme.test": {Addrs: addrs("10.0.0.5"), Alias: "cdn.test"},
	} {
		l := got[name]
		if !slices.Equal(l.Addrs, want.Addrs) || l.Stale != want.Stale || l.Alias != want.Alias {
			t.Errorf("%s: %+v, want %+v", name, l, want)
		}
	}
	if len(fresh) != 3 {
		t.Errorf("to save: %v", fresh)
	}
	if slices.Contains(dns.asked, "other.test") || slices.Contains(dns.asked, "unused.test") {
		t.Errorf("asked for names nobody needs: %v", dns.asked)
	}
	// The scope check sees all of it.
	c := scope.Context{Entries: in, Lookups: got}
	for addr, want := range map[string]scope.Verdict{"10.0.0.9": scope.Refused, "10.0.0.8": scope.Refused, "10.0.0.6": scope.Refused, "10.0.0.7": scope.Refused, "10.0.0.1": scope.Pending} {
		// 10.0.0.1 is only pending because pay.acme.test, which holds an
		// excluded page, has no known address.
		if d := c.Check(scope.Target{Addrs: scope.Single(netip.MustParseAddr(addr))}); d.Verdict != want {
			t.Errorf("%s: %s (%s), want %s", addr, d.Verdict, d.Reason, want)
		}
	}
}

func TestSlowLookupsDoNotHang(t *testing.T) {
	old := lookupTime
	lookupTime = 50 * time.Millisecond
	defer func() { lookupTime = old }()
	var many []string
	for range 40 {
		many = append(many, "!x"+string(rune('a'+len(many)%26))+string(rune('a'+len(many)/26))+".test")
	}
	start := time.Now()
	got, fresh := lookUp(context.Background(), &fakeDNS{hang: true}, entries(t, many...), nil, nil)
	if took := time.Since(start); took > 5*time.Second || len(fresh) != 0 || len(got) != 40 {
		t.Errorf("%v, %d fresh, %d names", took, len(fresh), len(got))
	}
}
