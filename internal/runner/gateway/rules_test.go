package gateway

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/xkaper001/rogue/internal/scope"
)

func rng(first, last string) scope.Range {
	return scope.Range{First: netip.MustParseAddr(first), Last: netip.MustParseAddr(last)}
}

func way(first, last string, ports ...uint16) scope.Way {
	return scope.Way{Range: rng(first, last), Ports: ports}
}

func TestRulesAreChecked(t *testing.T) {
	ok := scope.Gateway{
		Allow: []scope.Way{way("10.0.0.0", "10.0.0.255"), way("fd00:a::", "fd00:a::ffff", 80, 443)},
		Block: []scope.Range{rng("10.0.0.10", "10.0.0.10")},
		Alone: []netip.Addr{netip.MustParseAddr("10.0.0.5")},
	}
	if err := check(ok); err != nil {
		t.Error(err)
	}
	if !needsV6(ok) || needsV6(scope.Gateway{Allow: ok.Allow[:1]}) {
		t.Error("needsV6 is wrong")
	}
	for name, bad := range map[string]scope.Gateway{
		"backwards":       {Allow: []scope.Way{way("10.0.0.9", "10.0.0.1")}},
		"mixed":           {Allow: []scope.Way{way("10.0.0.1", "fd00::1")}},
		"empty":           {Allow: []scope.Way{{}}},
		"empty exclusion": {Block: []scope.Range{{}}},
		"disguised IPv4":  {Block: []scope.Range{rng("::ffff:10.0.0.1", "::ffff:10.0.0.1")}},
		"with a zone":     {Alone: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}},
		"no address":      {Alone: []netip.Addr{{}}},
		"own cables":      {Allow: []scope.Way{way("198.18.5.0", "198.18.5.255")}},
		"around them":     {Allow: []scope.Way{way("198.0.0.0", "198.255.255.255")}},
		"too many":        {Block: slices.Repeat([]scope.Range{rng("10.0.0.1", "10.0.0.1")}, maxRules+1)},
		"too many ports":  {Allow: []scope.Way{way("10.0.0.1", "10.0.0.1", make([]uint16, 101)...)}},
	} {
		if err := check(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
