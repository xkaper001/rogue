package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The names of the cables' ends.
const (
	upName     = "up"   // in the router, towards the host
	actionName = "eth0" // in the action's namespace
	hostPrefix = "rogue-"
)

// Gateway is the router of one workspace.
type Gateway struct {
	host, router     netns.NsHandle
	onHost, onRouter *netlink.Handle
	site             site
	up               cable
	upHost           string // the name of the cable's end on the host
	v6               bool

	mu     sync.Mutex
	last   int
	closed bool
	wg     sync.WaitGroup // namespaces being attached
}

// parts can fail on purpose in tests.
type parts struct {
	rules func(router netns.NsHandle) error
}

// Open builds a router namespace and its cable to the host network. The router
// has its rules before it has a cable, so there is never a moment without them.
// taken lists addresses the gateway must not use itself, such as the scope.
func Open(taken []netip.Prefix) (*Gateway, error) {
	host, err := netns.Get()
	if err != nil {
		return nil, err
	}
	return open(host, taken, parts{rules: dropAll})
}

// open takes over the host handle.
func open(host netns.NsHandle, taken []netip.Prefix, p parts) (_ *Gateway, err error) {
	g := &Gateway{host: host, router: netns.None()}
	defer func() {
		if err != nil {
			err = errors.Join(err, g.Close())
		}
	}()
	if g.site, err = newSite(rand.Reader); err != nil {
		return nil, err
	}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		g.v6 = true
	}
	if g.onHost, err = netlink.NewHandleAt(host); err != nil {
		return nil, err
	}
	if g.router, err = newNamespace(); err != nil {
		return nil, fmt.Errorf("making the router namespace: %w", err)
	}
	if err := p.rules(g.router); err != nil {
		return nil, fmt.Errorf("loading the firewall rules: %w", err)
	}
	if err := inside(g.router, func() error { return settings(g.v6, true) }); err != nil {
		return nil, fmt.Errorf("setting up the router: %w", err)
	}
	if g.onRouter, err = netlink.NewHandleAt(g.router); err != nil {
		return nil, err
	}
	used, err := inUse(g.onHost)
	if err != nil {
		return nil, err
	}
	if g.up, err = uplink(rand.Reader, g.site, append(used, taken...)); err != nil {
		return nil, err
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	name := hostPrefix + hex.EncodeToString(id[:])
	if err := g.connect(g.onHost, name, g.onRouter, g.router, upName, g.up); err != nil {
		return nil, fmt.Errorf("connecting the router: %w", err)
	}
	g.upHost = name
	return g, nil
}

// Close removes the router and its cables. Traffic stops at once.
func (g *Gateway) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	g.mu.Unlock()
	g.wg.Wait()
	var errs []error
	if g.upHost != "" {
		// The kernel would do this too, but later.
		errs = append(errs, remove(g.onHost, g.upHost))
	}
	for _, h := range []*netlink.Handle{g.onHost, g.onRouter} {
		if h != nil {
			h.Close()
		}
	}
	for _, ns := range []*netns.NsHandle{&g.router, &g.host} {
		if ns.IsOpen() {
			errs = append(errs, ns.Close())
		}
	}
	return errors.Join(errs...)
}

// Namespace is the private network of one action.
type Namespace struct {
	g    *Gateway
	ns   netns.NsHandle
	name string // the name of the cable's end in the router
	// The action's own addresses. Addr6 is not valid if the host has no IPv6.
	Addr4, Addr6 netip.Addr
}

// Attach makes the network for one action. Everything it sends goes to the
// router.
func (g *Gateway) Attach() (_ *Namespace, err error) {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, errors.New("the gateway is closed")
	}
	g.last++
	number := g.last
	g.wg.Add(1)
	g.mu.Unlock()
	defer g.wg.Done()

	c, err := g.site.actionCable(number)
	if err != nil {
		return nil, err
	}
	n := &Namespace{g: g, ns: netns.None(), Addr4: c.far4.Addr()}
	if g.v6 {
		n.Addr6 = c.far6.Addr()
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, n.close())
		}
	}()
	if n.ns, err = newNamespace(); err != nil {
		return nil, fmt.Errorf("making the action's namespace: %w", err)
	}
	if err := inside(n.ns, func() error { return settings(g.v6, false) }); err != nil {
		return nil, fmt.Errorf("setting up the action's network: %w", err)
	}
	h, err := netlink.NewHandleAt(n.ns)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	lo, err := h.LinkByName("lo")
	if err != nil {
		return nil, err
	}
	if err := h.LinkSetUp(lo); err != nil {
		return nil, err
	}
	name := fmt.Sprintf("act%d", number)
	if err := g.connect(g.onRouter, name, h, n.ns, actionName, c); err != nil {
		return nil, fmt.Errorf("connecting the action: %w", err)
	}
	n.name = name
	return n, nil
}

// Enter moves the calling thread into the action's network, so that a program
// it starts begins there. The caller must have locked the thread, and must
// never unlock it.
func (n *Namespace) Enter() error { return netns.Set(n.ns) }

// Close cuts the action's cable. The namespace itself goes away with the last
// program in it.
func (n *Namespace) Close() error {
	n.g.mu.Lock()
	if n.g.closed {
		n.name = "" // the router is gone, and the cable with it
	} else {
		n.g.wg.Add(1)
		defer n.g.wg.Done()
	}
	n.g.mu.Unlock()
	return n.close()
}

func (n *Namespace) close() error {
	var errs []error
	if n.name != "" {
		errs = append(errs, remove(n.g.onRouter, n.name))
		n.name = ""
	}
	if n.ns.IsOpen() {
		errs = append(errs, n.ns.Close())
	}
	return errors.Join(errs...)
}

// connect joins two namespaces with a cable. near is the end closer to the
// host, and the far end sends everything there.
func (g *Gateway) connect(near *netlink.Handle, nearName string, far *netlink.Handle, farNS netns.NsHandle, farName string, c cable) (err error) {
	attrs := netlink.NewLinkAttrs()
	attrs.Name = nearName
	if err := near.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: farName, PeerNamespace: netlink.NsFd(int(farNS))}); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, remove(near, nearName))
		}
	}()
	ends := []struct {
		h      *netlink.Handle
		name   string
		v4, v6 netip.Prefix
	}{{near, nearName, c.near4, c.near6}, {far, farName, c.far4, c.far6}}
	for _, e := range ends {
		link, err := e.h.LinkByName(e.name)
		if err != nil {
			return err
		}
		if err := e.h.AddrAdd(link, &netlink.Addr{IPNet: ipNet(e.v4)}); err != nil {
			return err
		}
		if g.v6 {
			// Nobody else is on the cable, so there is no need to look for a
			// second user of the address, which takes a second.
			if err := e.h.AddrAdd(link, &netlink.Addr{IPNet: ipNet(e.v6), Flags: unix.IFA_F_NODAD}); err != nil {
				return err
			}
		}
		if err := e.h.LinkSetUp(link); err != nil {
			return err
		}
	}
	link, err := far.LinkByName(farName)
	if err != nil {
		return err
	}
	gateways := []netip.Addr{c.near4.Addr()}
	if g.v6 {
		gateways = append(gateways, c.near6.Addr())
	}
	for _, via := range gateways {
		all := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if via.Is6() {
			all = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		if err := far.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(all), Gw: via.AsSlice()}); err != nil {
			return err
		}
	}
	return nil
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// remove deletes one end of a cable, which deletes the other end too.
func remove(h *netlink.Handle, name string) error {
	link, err := h.LinkByName(name)
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		return nil
	} else if err != nil {
		return err
	}
	return h.LinkDel(link)
}

// inUse lists every range the host has an address in or a route to.
func inUse(h *netlink.Handle) ([]netip.Prefix, error) {
	var out []netip.Prefix
	add := func(n *net.IPNet) {
		if n == nil {
			return
		}
		if a, ok := netip.AddrFromSlice(n.IP); ok {
			ones, _ := n.Mask.Size()
			out = append(out, netip.PrefixFrom(a.Unmap(), ones).Masked())
		}
	}
	addrs, err := h.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		add(a.IPNet)
	}
	routes, err := h.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	for _, r := range routes {
		add(r.Dst)
	}
	return out, nil
}

// inside runs f in a network namespace, on a thread that is thrown away
// afterwards, so that no other work can end up in the wrong network.
func inside(ns netns.NsHandle, f func() error) error {
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: Go ends the thread
		err := netns.Set(ns)
		if err == nil {
			err = f()
		}
		done <- err
	}()
	return <-done
}

func newNamespace() (netns.NsHandle, error) {
	type result struct {
		ns  netns.NsHandle
		err error
	}
	done := make(chan result)
	go func() {
		runtime.LockOSThread() // never unlocked: Go ends the thread
		ns, err := netns.New()
		done <- result{ns, err}
	}()
	r := <-done
	if r.err != nil {
		return netns.None(), r.err
	}
	return r.ns, nil
}

// settings are the kernel's network options for the namespace of this thread. A
// new namespace may copy them from the host, so each one is set.
func settings(v6, router bool) error {
	forward := "0"
	if router {
		forward = "1"
	}
	type option struct{ name, value string }
	options := []option{{"ipv4/ip_forward", forward}} // first, because it resets others
	for _, k := range []string{"all", "default"} {
		options = append(options,
			option{"ipv4/conf/" + k + "/rp_filter", "1"},
			option{"ipv4/conf/" + k + "/accept_source_route", "0"},
			option{"ipv4/conf/" + k + "/accept_redirects", "0"},
			option{"ipv4/conf/" + k + "/send_redirects", "0"})
		if v6 {
			options = append(options,
				option{"ipv6/conf/" + k + "/disable_ipv6", "0"},
				option{"ipv6/conf/" + k + "/forwarding", forward},
				option{"ipv6/conf/" + k + "/accept_ra", "0"},
				option{"ipv6/conf/" + k + "/accept_source_route", "-1"},
				option{"ipv6/conf/" + k + "/accept_redirects", "0"})
		}
	}
	for _, o := range options {
		if err := os.WriteFile("/proc/sys/net/"+o.name, []byte(o.value), 0); err != nil {
			return err
		}
	}
	return nil
}

// dropAll loads rules that let nothing in, out or through.
func dropAll(router netns.NsHandle) error {
	c, err := nftables.New(nftables.WithNetNSFd(int(router)))
	if err != nil {
		return err
	}
	table := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "rogue"})
	drop := nftables.ChainPolicyDrop
	for name, hook := range map[string]*nftables.ChainHook{
		"into": nftables.ChainHookInput, "through": nftables.ChainHookForward, "out": nftables.ChainHookOutput,
	} {
		c.AddChain(&nftables.Chain{Name: name, Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: hook, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	}
	return c.Flush()
}
