package gateway

import (
	"fmt"
	"net/netip"
)

// maxBlocked is how many different things one action can have stopped before
// Rogue only says that there were more.
const maxBlocked = 2000

// Blocked is a run of ports the gateway stopped a tool from reaching.
type Blocked struct {
	Address  netip.Addr `json:"address"`
	Protocol string     `json:"protocol"`        // tcp, udp, icmp or another
	First    uint16     `json:"first,omitempty"` // 0 if the protocol has no ports
	Last     uint16     `json:"last,omitempty"`
}

// Holds reports whether a port is among them.
func (b Blocked) Holds(address netip.Addr, protocol string, port int) bool {
	return b.Address == address && b.Protocol == protocol && int(b.First) <= port && port <= int(b.Last)
}

func (b Blocked) String() string {
	switch {
	case b.First == 0 && b.Last == 0:
		return fmt.Sprintf("%s (%s)", b.Address, b.Protocol)
	case b.First == b.Last:
		return fmt.Sprintf("%s port %d/%s", b.Address, b.First, b.Protocol)
	}
	return fmt.Sprintf("%s ports %d-%d/%s", b.Address, b.First, b.Last, b.Protocol)
}
