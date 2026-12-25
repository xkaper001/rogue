package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The tunnel ends in the router, behind the rules. So everything is checked
// before it is encrypted, and a VPN can never change the routes of the host.
//
//	action ──▶ router: rules ──▶ vpn device ──▶ VPN program ──▶ up ──▶ host network

// OpenTunnel makes the tunnel's device and lets the router reach the VPN's
// server. A device that is not WireGuard's belongs to the user who runs the VPN
// program. Nothing goes in before RouteTunnel.
func (g *Gateway) OpenTunnel(t Tunnel, wireGuard bool, user uint32) (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errClosed
	}
	if err := g.closeTunnel(); err != nil {
		return err
	}
	if len(t.Servers) == 0 || !wireGuard && user == 0 {
		return errors.New("the VPN has no server, or its program would run as root")
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, g.closeTunnel())
		}
	}()
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.MTU = TunnelDevice, t.MTU
	if wireGuard {
		err = g.onRouter.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs})
	} else {
		attrs.MTU = 0
		err = inside(g.router, func() error {
			return netlink.LinkAdd(&netlink.Tuntap{LinkAttrs: attrs, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_NO_PI | netlink.TUNTAP_TUN_EXCL, Owner: user, Group: user})
		})
	}
	if err != nil {
		return fmt.Errorf("making the VPN's network device: %w", err)
	}
	link, err := g.onRouter.LinkByName(TunnelDevice)
	if err != nil {
		return err
	}
	if t.MTU > 0 {
		if err := g.onRouter.LinkSetMTU(link, t.MTU); err != nil {
			return err
		}
	}
	g.tunnel = &t
	if err := g.load(); err != nil {
		return fmt.Errorf("loading the firewall rules: %w", err)
	}
	if err := g.tellNames(); err != nil {
		return err
	}
	if err := g.openHost(); err != nil {
		return fmt.Errorf("letting the VPN reach its server: %w", err)
	}
	g.allows = true
	// The server stays reachable whatever the VPN routes.
	up, err := g.onRouter.LinkByName(upName)
	if err != nil {
		return err
	}
	for _, s := range t.Servers {
		a, via := s.Addr.Addr(), g.up.near4.Addr()
		if a.Is6() {
			if !g.v6 {
				continue
			}
			via = g.up.near6.Addr()
		}
		if err := g.onRouter.RouteReplace(&netlink.Route{LinkIndex: up.Attrs().Index, Dst: ipNet(netip.PrefixFrom(a, a.BitLen())), Gw: via.AsSlice()}); err != nil {
			return err
		}
	}
	return nil
}

// InRouter runs f on a thread in the router's network.
func (g *Gateway) InRouter(f func() error) error { return inside(g.router, f) }

// RouteTunnel gives the device this side's addresses, and sends routes through
// it. The rules still decide what may go in.
func (g *Gateway) RouteTunnel(addresses []netip.Addr, routes []netip.Prefix) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.tunnel == nil {
		return errClosed
	}
	link, err := g.onRouter.LinkByName(TunnelDevice)
	if err != nil {
		return err
	}
	old, err := g.onRouter.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	has := map[bool]bool{}
	var keep []netip.Addr
	for _, a := range addresses {
		if a.Is6() && !g.v6 {
			continue
		}
		has[a.Is6()] = true
		keep = append(keep, a)
		if err := g.onRouter.AddrReplace(link, &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(a, a.BitLen())), Flags: unix.IFA_F_NODAD}); err != nil {
			return fmt.Errorf("this side's address: %w", err)
		}
	}
	for _, o := range old {
		if a, ok := netip.AddrFromSlice(o.IP); ok && !slices.Contains(keep, a.Unmap()) && !a.IsLinkLocalUnicast() {
			if err := g.onRouter.AddrDel(link, &o); err != nil {
				return err
			}
		}
	}
	if err := g.onRouter.LinkSetUp(link); err != nil {
		return err
	}
	for _, r := range routes {
		r = netip.PrefixFrom(r.Addr().Unmap(), r.Bits()).Masked()
		if !has[r.Addr().Is6()] {
			continue
		}
		for _, half := range halves(r) {
			if err := g.onRouter.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(half), Scope: netlink.SCOPE_LINK}); err != nil {
				return fmt.Errorf("the way to %s: %w", r, err)
			}
		}
	}
	return nil
}

// halves splits a route for everything in two. Each wins from the router's own
// route for everything, which stays for the VPN's server.
func halves(r netip.Prefix) []netip.Prefix {
	if r.Bits() > 0 {
		return []netip.Prefix{r}
	}
	if r.Addr().Is6() {
		return []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
	}
	return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
}

// CloseTunnel removes the device, and with it everything that went through it.
func (g *Gateway) CloseTunnel() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	return g.closeTunnel()
}

func (g *Gateway) closeTunnel() error {
	err := remove(g.onRouter, TunnelDevice)
	if g.tunnel == nil {
		return err
	}
	servers := g.tunnel.Servers
	g.tunnel = nil
	for _, s := range servers {
		a := s.Addr.Addr()
		_ = g.onRouter.RouteDel(&netlink.Route{Dst: ipNet(netip.PrefixFrom(a, a.BitLen()))}) // it may be there once for two ports
	}
	return errors.Join(err, g.load(), g.tellNames())
}
