package scope

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// Way is somewhere the gateway lets tools go.
type Way struct {
	Range
	Ports []uint16 // TCP. Empty means every port and protocol
}

// Gateway is the scope as the gateway sees it: addresses only. Block beats
// Allow, and what neither holds is blocked too.
type Gateway struct {
	Allow []Way
	Block []Range
	// Alone holds the addresses the operator added on their own. Only these
	// may be the tools host itself, which knows its addresses better than the
	// app does.
	Alone []netip.Addr
	Names []Name
	// OnlyVPN sends everything through the workspace's VPN. Without a tunnel,
	// nothing passes at all.
	OnlyVPN bool `json:",omitempty"`
}

// Name is a name tools may look up, or must not.
type Name struct {
	Host  string // in lower case
	Under bool   // the names below it, not the name itself
	Block bool   // beats every name that is allowed
}

// AllowsName reports whether tools may look up a name. What it leads to is a
// separate question, which the addresses answer.
func (g Gateway) AllowsName(name string) bool {
	host, err := ParseHost(name)
	if err != nil {
		return false
	}
	ok := false
	for _, n := range g.Names {
		if host == n.Host && !n.Under || n.Under && strings.HasSuffix(host, "."+n.Host) {
			if n.Block {
				return false
			}
			ok = true
		}
	}
	return ok
}

// Gateway says what the gateway must let through.
func (c Context) Gateway() Gateway {
	var g Gateway
	for _, r := range c.included() {
		g.Allow = append(g.Allow, Way{Range: r})
	}
	for _, e := range c.Entries {
		// An excluded page leaves the rest of its website in scope.
		if e.host != "" && (e.Rule == Include || e.wholeSite()) {
			g.Names = append(g.Names, Name{Host: e.host, Under: e.Type == TypeWildcard, Block: e.Rule == Exclude})
		}
		if e.Rule != Include {
			continue
		}
		var ports []uint16
		if e.Covers != WholeServer {
			ports = e.webPorts()
		}
		switch e.Type {
		case TypeIP:
			g.Alone = append(g.Alone, e.addrs.First)
		case TypeCIDR:
		default:
			if e.addrs.First.IsValid() { // a website at an address
				g.Allow = append(g.Allow, Way{e.addrs, e.webPorts()})
			}
			for _, a := range e.Confirmed {
				// An address in scope in its own right is allowed above.
				if a = a.Unmap().WithZone(""); c.neverByName(a) == "" {
					g.Allow = append(g.Allow, Way{Single(a), ports})
				}
			}
		}
	}
	for _, x := range c.exclusions() {
		g.Block = append(g.Block, x.Range)
	}
	for _, a := range slices.SortedFunc(maps.Keys(c.gatewayBlocks()), netip.Addr.Compare) {
		g.Block = append(g.Block, Single(a))
	}
	return g
}
