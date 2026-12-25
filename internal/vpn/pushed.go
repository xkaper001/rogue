package vpn

import (
	"net/netip"
	"slices"
	"strings"
)

// Pushed is what an OpenVPN server told this side. All of it is information:
// Rogue routes only what is in scope, and asks before it uses a name server.
type Pushed struct {
	Addresses []netip.Addr // of this side
	Routes    []netip.Prefix
	Names     []netip.Addr
}

// ReadPushed reads the message with which a server sends its options.
func ReadPushed(message string) (p Pushed) {
	for option := range strings.SplitSeq(message, ",") {
		w := strings.Fields(option)
		if len(w) < 2 || len(p.Routes)+len(p.Names)+len(p.Addresses) >= maxEntries {
			continue
		}
		switch w[0] {
		case "ifconfig":
			if a, err := netip.ParseAddr(w[1]); err == nil && a.Is4() && plain(a) {
				p.Addresses = append(p.Addresses, a)
			}
		case "ifconfig-ipv6":
			if r, err := netip.ParsePrefix(w[1]); err == nil && r.Addr().Is6() && plain(r.Addr()) {
				p.Addresses = append(p.Addresses, r.Addr())
			}
		case "route":
			if r, ok := route(w[1:]); ok {
				p.Routes = append(p.Routes, r)
			}
		case "route-ipv6":
			if r, err := netip.ParsePrefix(w[1]); err == nil {
				p.Routes = append(p.Routes, r.Masked())
			}
		case "dhcp-option":
			if a, ok := nameServer(w[1:]); ok && !slices.Contains(p.Names, a) {
				p.Names = append(p.Names, a)
			}
		}
	}
	return p
}
