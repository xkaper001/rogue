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
	"strconv"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/scope"
)

// The names of the cables' ends.
const (
	upName     = "up"   // in the router, towards the host
	actionName = "eth0" // in the action's namespace
	hostPrefix = "rogue-"
)

// Gateway is the router of one workspace.
type Gateway struct {
	host     hostLink
	router   netns.NsHandle
	onRouter *netlink.Handle
	site     site
	up       cable
	upHost   string // the name of the cable's end on the host
	v6       bool

	mu      sync.Mutex
	last    int
	actions map[int]cable
	allowed scope.Gateway
	closed  bool
	allows  bool    // the host passes traffic on
	tunnel  *Tunnel // nil without a VPN

	lost     chan struct{} // closed when the cable to the host is gone
	losing   sync.Once
	resolv   string        // the file where the host lists its name servers
	most     uint32        // open connections
	names    *namesProcess // nil until StartNames
	stopWait chan struct{}
}

// Open builds a router namespace and its cable to the host network. The router
// has its rules before it has a cable, so there is never a moment without them.
// Nothing passes until Allow says what may.
func Open() (*Gateway, error) {
	host, err := netns.Get()
	if err != nil {
		return nil, err
	}
	return open(host, stateDir, (*Gateway).load)
}

// open takes over the host handle.
func open(host netns.NsHandle, state string, load func(*Gateway) error) (_ *Gateway, err error) {
	g := &Gateway{host: hostLink{ns: host, state: state}, router: netns.None(), resolv: "/etc/resolv.conf", most: mostConnections(), actions: map[int]cable{}, lost: make(chan struct{}), stopWait: make(chan struct{})}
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
	if g.host.h, err = netlink.NewHandleAt(host); err != nil {
		return nil, err
	}
	if g.router, err = newNamespace(); err != nil {
		return nil, fmt.Errorf("making the router namespace: %w", err)
	}
	if err := load(g); err != nil {
		return nil, fmt.Errorf("loading the firewall rules: %w", err)
	}
	if err := inside(g.router, func() error { return settings(g.v6, true) }); err != nil {
		return nil, fmt.Errorf("setting up the router: %w", err)
	}
	if g.onRouter, err = netlink.NewHandleAt(g.router); err != nil {
		return nil, err
	}
	used, err := inUse(g.host.h)
	if err != nil {
		return nil, err
	}
	if g.up, err = uplink(rand.Reader, g.site, used); err != nil {
		return nil, err
	}
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	name := hostPrefix + hex.EncodeToString(id[:])
	// Clears away what a runner that was stopped by force left on the host.
	if err := g.host.tidy(); err != nil {
		return nil, fmt.Errorf("tidying the host's rules: %w", err)
	}
	if err := g.connect(g.host.h, name, g.onRouter, g.router, upName, g.up); err != nil {
		return nil, fmt.Errorf("connecting the router: %w", err)
	}
	g.upHost = name
	if err := g.watch(); err != nil {
		return nil, fmt.Errorf("watching the router: %w", err)
	}
	go g.keep()
	return g, nil
}

// watch notices when something else removes the router's cable. Traffic has
// stopped by then, and what the tools report would be wrong.
func (g *Gateway) watch() error {
	link, err := g.host.h.LinkByName(g.upHost)
	if err != nil {
		return err
	}
	index := link.Attrs().Index
	changes := make(chan netlink.LinkUpdate, 16)
	if err := netlink.LinkSubscribeAt(g.host.ns, changes, g.stopWait); err != nil {
		return err
	}
	go func() {
		for c := range changes {
			gone := c.Header.Type == unix.RTM_DELLINK || c.Attrs().Flags&net.FlagUp == 0
			if c.Attrs().Index == index && gone {
				break
			}
		}
		g.lose()
		for range changes { // until the subscription ends
		}
	}()
	return nil
}

func (g *Gateway) lose() { g.losing.Do(func() { close(g.lost) }) }

// Lost is closed when the gateway stopped working.
func (g *Gateway) Lost() <-chan struct{} { return g.lost }

// load replaces all rules in the router with what is true now.
func (g *Gateway) load() error {
	var own []netip.Addr
	addrs, err := g.host.h.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			own = append(own, ip.Unmap())
		}
	}
	return loadRouter(g.router, g.allowed, g.tunnel, own, g.actions, g.most)
}

var errClosed = errors.New("the gateway is closed")

// Allow replaces what may pass, for everything that runs and will run. The
// change is one step: no packet meets a half-written list. If it fails, the
// earlier rules still hold.
func (g *Gateway) Allow(r scope.Gateway) error {
	if err := check(r); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return errClosed
	}
	old := g.allowed
	g.allowed = r
	err := g.load()
	if err == nil {
		err = g.tellNames()
	}
	if err == nil {
		err = g.openHost()
	}
	if err != nil {
		g.allowed = old
		return fmt.Errorf("loading the firewall rules: %w", err)
	}
	g.allows = true
	return nil
}

// Close removes the router and its cables. Traffic stops at once.
func (g *Gateway) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	if g.names != nil {
		_ = g.names.in.Close() // the process ends with it
	}
	close(g.stopWait)
	var errs []error
	if g.upHost != "" {
		// The kernel would do this too, but later.
		errs = append(errs, remove(g.host.h, g.upHost), g.host.tidy())
	}
	for _, h := range []*netlink.Handle{g.host.h, g.onRouter} {
		if h != nil {
			h.Close()
		}
	}
	for _, ns := range []*netns.NsHandle{&g.router, &g.host.ns} {
		if ns.IsOpen() {
			errs = append(errs, ns.Close())
		}
	}
	return errors.Join(errs...)
}

// Name is what the gateway is called on the host.
func (g *Gateway) Name() string { return g.upHost }

// Tidy clears away what a runner that was stopped by force left on the host.
// It first waits until the kernel has removed the gateway with this name.
func Tidy(name string) error {
	ns, err := netns.Get()
	if err != nil {
		return err
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	for range 100 {
		var missing netlink.LinkNotFoundError
		if _, err := h.LinkByName(name); errors.As(err, &missing) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return hostLink{ns, h, stateDir}.tidy()
}

// Namespace is the private network of one action.
type Namespace struct {
	g      *Gateway
	number int
	ns     netns.NsHandle
	server netip.Addr
	// The action's own addresses. Addr6 is not valid if the host has no IPv6.
	Addr4, Addr6 netip.Addr
}

func actionCableName(n int) string { return actPrefix + strconv.Itoa(n) }

// Attach makes the network for one action. Everything it sends goes to the
// router, at most rate packets a second. 0 means no limit.
func (g *Gateway) Attach(rate int) (_ *Namespace, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, errClosed
	}
	if rate < 0 || rate > maxRate {
		return nil, errors.New("the traffic limit makes no sense")
	}
	c, err := g.site.actionCable(g.last + 1)
	if err != nil {
		return nil, err
	}
	g.last++
	n := &Namespace{g: g, number: g.last, ns: netns.None(), Addr4: c.far4.Addr(), server: c.near4.Addr()}
	if g.v6 {
		n.Addr6 = c.far6.Addr()
	}
	g.actions[n.number] = c
	if g.names != nil {
		g.names.mu.Lock()
		g.names.found[n.Addr4] = nil // from now on, it is known
		g.names.mu.Unlock()
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, n.close())
		}
	}()
	// The router knows the action's address before the action can send.
	if err := g.load(); err != nil {
		return nil, fmt.Errorf("loading the firewall rules: %w", err)
	}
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
	if err := g.connect(g.onRouter, actionCableName(n.number), h, n.ns, actionName, c); err != nil {
		return nil, fmt.Errorf("connecting the action: %w", err)
	}
	if rate > 0 {
		if err := n.limit(h, rate); err != nil {
			return nil, err
		}
	}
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
	defer n.g.mu.Unlock()
	return n.close()
}

func (n *Namespace) close() error {
	var errs []error
	if _, ok := n.g.actions[n.number]; ok && !n.g.closed {
		delete(n.g.actions, n.number)
		if n.g.names != nil {
			n.g.names.mu.Lock()
			delete(n.g.names.found, n.Addr4)
			n.g.names.mu.Unlock()
		}
		errs = append(errs, remove(n.g.onRouter, actionCableName(n.number)), n.g.load())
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
	if g.v6 && near == g.host.h {
		if err := inside(g.host.ns, func() error { return set("ipv6/conf/"+nearName+"/accept_dad", "0") }); err != nil {
			return err
		}
	}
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
			// second user of the address. The kernel drops packets while it
			// looks, and a tool would report open ports as filtered.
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
				option{"ipv6/conf/" + k + "/accept_dad", "0"}, // see connect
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
