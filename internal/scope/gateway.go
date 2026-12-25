package scope

import (
	"maps"
	"net/netip"
	"slices"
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
}

// Gateway says what the gateway must let through.
func (c Context) Gateway() Gateway {
	var g Gateway
	for _, r := range c.included() {
		g.Allow = append(g.Allow, Way{Range: r})
	}
	for _, e := range c.Entries {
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
