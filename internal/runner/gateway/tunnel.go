package gateway

import "net/netip"

// TunnelDevice is the name of the VPN's network device in the router.
const TunnelDevice = "vpn"

// Server is where a VPN's encrypted traffic goes.
type Server struct {
	Addr netip.AddrPort
	TCP  bool
}

// Tunnel is what the router needs to know about the workspace's VPN.
type Tunnel struct {
	Servers []Server
	// Names are the name servers to ask through the tunnel, instead of the
	// host's own. Only those the operator chose.
	Names []netip.Addr
	MTU   int
}
