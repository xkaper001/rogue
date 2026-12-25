package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/scope"
)

func must(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

// machine is one computer of a made-up client.
type machine struct {
	name  string
	ns    netns.NsHandle
	addrs map[bool]netip.Addr // by "is IPv6"

	mu   sync.Mutex
	seen []string
	sent []string // for a failed test to show
}

// lab is a made-up tools host, joined to a made-up client network.
type lab struct {
	t       *testing.T
	host    netns.NsHandle
	ok, bad *machine
	g       *Gateway
	tool    *Namespace
	v6      []bool
}

const labRange4, labRange6 = "10.0.0.0/24", "fd00:a::/64"

func newLab(t *testing.T) *lab {
	l := &lab{t: t, host: madeUpHost(t), v6: []bool{false}}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		l.v6 = append(l.v6, true)
	}
	onHost, err := netlink.NewHandleAt(l.host)
	must(t, err)
	t.Cleanup(onHost.Close)
	// The switch is a machine of its own: a bridge on the host would pass its
	// packets through the host's firewall.
	sw, err := newNamespace()
	must(t, err)
	t.Cleanup(func() { _ = sw.Close() })
	if len(l.v6) > 1 {
		for _, ns := range []netns.NsHandle{l.host, sw} {
			must(t, inside(ns, func() error { return set("ipv6/conf/default/accept_dad", "0") }))
		}
	}
	h, err := netlink.NewHandleAt(sw)
	must(t, err)
	t.Cleanup(h.Close)
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "switch"
	bridge := &netlink.Bridge{LinkAttrs: attrs}
	must(t, h.LinkAdd(bridge), h.LinkSetUp(bridge))
	attrs = netlink.NewLinkAttrs()
	attrs.Name = "host"
	must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "lan", PeerNamespace: netlink.NsFd(int(l.host))}))
	port, err := h.LinkByName("host")
	must(t, err, h.LinkSetMaster(port, bridge), h.LinkSetUp(port))
	l.address(onHost, "lan", "10.0.0.1/24", "fd00:a::1/64")
	l.ok = l.machine(h, "ok", "10.0.0.5", "fd00:a::5")
	l.bad = l.machine(h, "bad", "10.0.0.10", "fd00:a::10")
	must(t, serve(l.host, "tools host", "22"))

	l.g, err = openOn(t, l.host, (*Gateway).load)
	must(t, err)
	t.Cleanup(func() {
		if err := l.g.Close(); err != nil {
			t.Error(err)
		}
	})
	must(t, l.g.Allow(labScope()))
	l.tool, err = l.g.Attach(0)
	must(t, err)
	t.Cleanup(func() { _ = l.tool.Close() })
	return l
}

func labScope() scope.Gateway {
	r4, _ := scope.ParseCIDR(labRange4)
	r6, _ := scope.ParseCIDR(labRange6)
	return scope.Gateway{
		Allow: []scope.Way{{Range: r4}, {Range: r6}},
		Block: []scope.Range{rng("10.0.0.10", "10.0.0.10"), rng("fd00:a::10", "fd00:a::10"), rng("10.0.0.0", "10.0.0.0"), rng("10.0.0.255", "10.0.0.255")},
	}
}

func (l *lab) address(h *netlink.Handle, name string, addrs ...string) {
	l.t.Helper()
	link, err := h.LinkByName(name)
	must(l.t, err)
	for _, a := range addrs {
		p := netip.MustParsePrefix(a)
		if p.Addr().Is6() && len(l.v6) == 1 {
			continue
		}
		flags := 0
		if p.Addr().Is6() {
			flags = unix.IFA_F_NODAD
		}
		must(l.t, h.AddrAdd(link, &netlink.Addr{IPNet: ipNet(p), Flags: flags}))
	}
	must(l.t, h.LinkSetUp(link))
}

// machine adds a computer that answers on port 80 and counts every packet that
// reaches it.
func (l *lab) machine(sw *netlink.Handle, name, v4, v6 string) *machine {
	t := l.t
	t.Helper()
	ns, err := newNamespace()
	must(t, err)
	t.Cleanup(func() { _ = ns.Close() })
	m := &machine{name: name, ns: ns, addrs: map[bool]netip.Addr{false: netip.MustParseAddr(v4), true: netip.MustParseAddr(v6)}}
	// A careless machine: it obeys source routing and answers broadcasts.
	must(t, inside(ns, func() error {
		return errors.Join(settings(len(l.v6) > 1, false), set("ipv4/ip_forward", "1"),
			set("ipv4/conf/all/accept_source_route", "1"), set("ipv4/conf/default/accept_source_route", "1"),
			set("ipv4/conf/all/rp_filter", "0"), set("ipv4/conf/default/rp_filter", "0"),
			set("ipv4/icmp_echo_ignore_broadcasts", "0"))
	}))
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	must(t, sw.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "eth0", PeerNamespace: netlink.NsFd(int(ns))}))
	port, err := sw.LinkByName(name)
	must(t, err)
	bridge, err := sw.LinkByName("switch")
	must(t, err, sw.LinkSetMaster(port, bridge), sw.LinkSetUp(port))
	h, err := netlink.NewHandleAt(ns)
	must(t, err)
	defer h.Close()
	l.address(h, "eth0", v4+"/24", v6+"/64")
	eth, err := h.LinkByName("eth0")
	must(t, err, h.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: ipNet(netip.MustParsePrefix("0.0.0.0/0")), Gw: net.IPv4(10, 0, 0, 1)}))

	must(t, m.listen(t), serve(ns, name, "80"))
	return m
}

// listen writes down every packet that arrives, before anything can drop it.
func (m *machine) listen(t *testing.T) error { return m.listenOn(t, "eth0", false) }

// listenOn also writes down how machines find each other, if everything is set.
func (m *machine) listenOn(t *testing.T, cable string, everything bool) error {
	const all = 0x0300 // ETH_P_ALL, in network order
	var fd int
	if err := inside(m.ns, func() (err error) {
		if fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, all); err != nil {
			return err
		}
		eth, err := net.InterfaceByName(cable)
		if err != nil {
			return err
		}
		// Room for a flood. The usual buffer holds a few hundred packets.
		return errors.Join(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 16<<20),
			unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: eth.Index}),
			unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}))
	}); err != nil {
		return err
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(stop)
		<-stopped
		// A record with holes could hide a leak.
		if s, err := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); err != nil || s.Drops > 0 {
			t.Errorf("%s: the recorder missed packets: %+v, %v", m.name, s, err)
		}
		_ = unix.Close(fd)
	})
	go func() {
		defer close(stopped)
		b := make([]byte, 2000)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, from, err := unix.Recvfrom(fd, b, 0)
			if err != nil {
				continue // nothing arrived for a moment
			}
			if l, ok := from.(*unix.SockaddrLinklayer); !ok || l.Pkttype == unix.PACKET_OTHERHOST {
				continue
			} else if text := describe(b[:n], everything); text != "" {
				m.mu.Lock()
				if l.Pkttype == unix.PACKET_OUTGOING {
					m.sent = append(m.sent, text)
				} else {
					m.seen = append(m.seen, text)
				}
				m.mu.Unlock()
			}
		}
	}()
	return nil
}

// describe says what a packet is. It is empty for what the machines of any
// network send to find each other: ARP, and multicast group and neighbour
// messages. Those never leave their own cable.
func describe(p []byte, everything bool) string {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		src, _ := netip.AddrFromSlice(p[12:16])
		dst, _ := netip.AddrFromSlice(p[16:20])
		if !everything && p[9] == unix.IPPROTO_IGMP && dst.IsMulticast() {
			return ""
		}
		return fmt.Sprintf("%s to %s, protocol %d", src, dst, p[9]) + tcpDetails(p[9], p[min(int(p[0]&15)*4, len(p)):])
	case len(p) >= 48 && p[0]>>4 == 6:
		src, _ := netip.AddrFromSlice(p[8:24])
		dst, _ := netip.AddrFromSlice(p[24:40])
		kind := p[40]
		if p[6] == 0 { // group messages carry an extra header
			kind = p[min(48, len(p)-1)]
		}
		if p[6] == unix.IPPROTO_ICMPV6 && everything {
			return fmt.Sprintf("%s to %s, ICMPv6 %d", src, dst, kind)
		}
		if !everything && (p[6] == unix.IPPROTO_ICMPV6 || p[6] == 0) && (kind >= 130 && kind <= 136 || kind == 143) && (dst.IsMulticast() || p[7] == 255) {
			return ""
		}
		return fmt.Sprintf("%s to %s, protocol %d", src, dst, p[6]) + tcpDetails(p[6], p[40:])
	}
	return ""
}

// tcpDetails tells the hand-made packets, which only open a connection and have
// number 1, from the rest of an earlier connection.
func tcpDetails(protocol byte, p []byte) string {
	if protocol != unix.IPPROTO_TCP || len(p) < 14 {
		return ""
	}
	return fmt.Sprintf(", port %d to %d, number %d, flags %#x", binary.BigEndian.Uint16(p), binary.BigEndian.Uint16(p[2:]), binary.BigEndian.Uint32(p[4:]), p[13])
}

func (m *machine) answers() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.sent)
}

// packets lists what reached the machine since the last call.
func (m *machine) packets() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.seen
	m.seen = nil
	return out
}

// hops writes down what passes every cable between the tool and the client, for
// a failed test to show.
func (l *lab) hops() func() string {
	l.t.Helper()
	path := []struct {
		name, cable string
		ns          netns.NsHandle
	}{{"tool", actionName, l.tool.ns}, {"router, tool side", actionCableName(l.tool.number), l.g.router},
		{"router, host side", upName, l.g.router}, {"host, router side", l.g.upHost, l.host}, {"host, client side", "lan", l.host}}
	var all []*machine
	for _, p := range path {
		m := &machine{name: p.name, ns: p.ns}
		must(l.t, m.listenOn(l.t, p.cable, true))
		all = append(all, m)
	}
	return func() string {
		var b strings.Builder
		for i, m := range all {
			fmt.Fprintf(&b, "\n%s: in %q, out %q", m.name, m.packets(), m.answers())
			_ = inside(path[i].ns, func() error {
				text, _ := os.ReadFile("/proc/thread-self/net/snmp6")
				for line := range strings.Lines(string(text)) {
					f := strings.Fields(line)
					if len(f) == 2 && f[1] != "0" && strings.HasPrefix(f[0], "Ip6") && !strings.Contains(f[0], "Octets") {
						fmt.Fprintf(&b, " %s=%s", f[0], f[1])
					}
				}
				return nil
			})
		}
		return b.String()
	}
}

// serve answers every connection with a name. It names each family, because Go
// tries IPv6 only once, and remembers a namespace where it did not work yet.
func serve(ns netns.NsHandle, name, port string) error {
	return inside(ns, func() error {
		for _, network := range []string{"tcp4", "tcp6"} {
			s, err := net.Listen(network, ":"+port)
			if err != nil {
				if _, missing := os.Stat("/proc/net/if_inet6"); network == "tcp6" && missing != nil {
					return nil // this computer has no IPv6
				}
				return err
			}
			go func() {
				for {
					c, err := s.Accept()
					if err != nil {
						return
					}
					go func() {
						// Without this, Go ends the connection whenever it tidies
						// up, and its last packets land in the middle of an attack.
						defer c.Close()
						_, _ = fmt.Fprint(c, name)
						_, _ = io.Copy(c, c)
					}()
				}
			}()
		}
		return nil
	})
}

func dial(ns netns.NsHandle, a netip.Addr, port uint16, wait time.Duration) (c net.Conn, name string) {
	_ = inside(ns, func() (err error) {
		if c, err = net.DialTimeout("tcp", netip.AddrPortFrom(a, port).String(), wait); err != nil {
			c = nil
		}
		return err
	})
	if c == nil {
		return nil, ""
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 50)
	n, _ := c.Read(b)
	return c, string(b[:n])
}

func (l *lab) reaches(a netip.Addr, port uint16) string {
	c, name := dial(l.tool.ns, a, port, 700*time.Millisecond)
	if c != nil {
		_ = c.Close()
	}
	return name
}

// raw puts packets straight on the tool's cable, as nmap does.
func (l *lab) raw(packets [][]byte) {
	l.t.Helper()
	router, err := l.g.onRouter.LinkByName(actionCableName(l.tool.number))
	must(l.t, err)
	must(l.t, inside(l.tool.ns, func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		me, err := net.InterfaceByName(actionName)
		if err != nil {
			return err
		}
		for _, p := range packets {
			to := &unix.SockaddrLinklayer{Ifindex: me.Index, Protocol: 0x0008, Halen: 6} // IPv4, in network order
			if p[0]>>4 == 6 {
				to.Protocol = 0xdd86
			}
			copy(to.Addr[:], router.Attrs().HardwareAddr)
			if err := unix.Sendto(fd, p, 0, to); err != nil {
				return err
			}
		}
		return nil
	}))
}

// careless turns the kernel's own checks off or on, for the machine of ns.
func (l *lab) careless(ns netns.NsHandle, on bool) {
	l.t.Helper()
	filter, route := "1", "0"
	if on {
		filter, route = "0", "1"
	}
	must(l.t, inside(ns, func() error {
		all, err := net.Interfaces()
		for _, i := range append(all, net.Interface{Name: "all"}) {
			err = errors.Join(err, set("ipv4/conf/"+i.Name+"/bc_forwarding", route), set("ipv4/conf/"+i.Name+"/rp_filter", filter), set("ipv4/conf/"+i.Name+"/accept_source_route", route))
		}
		return err
	}))
}

// wallOff leaves only address translation, to prove that a test can see a leak.
func (l *lab) wallOff() {
	l.t.Helper()
	l.careless(l.g.router, true)
	l.careless(l.host, true)
	r, err := newRuleset(l.g.router, "rogue")
	must(l.t, err)
	r.c.DelTable(r.table)
	r.c.AddTable(r.table)
	r.masquerade(match{}.to(upName))
	must(l.t, r.c.Flush())
}

func (l *lab) wallOn() {
	l.t.Helper()
	l.g.mu.Lock()
	defer l.g.mu.Unlock()
	must(l.t, l.g.load())
	l.careless(l.g.router, false) // the host stays careless
}

func family(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

func TestRootAttacksOnAnExcludedMachine(t *testing.T) {
	attacks := []struct {
		name string
		to   func(*lab) *machine // who must not get anything
		run  func(l *lab, me, ok, bad netip.Addr)
	}{
		{"ordinary connection", excluded, func(l *lab, _, _, bad netip.Addr) { l.reaches(bad, 80) }},
		{"raw packets", excluded, func(l *lab, me, _, bad netip.Addr) { l.raw(plain(me, bad)) }},
		{"fragments", excluded, func(l *lab, me, _, bad netip.Addr) { l.raw(fragments(me, bad)) }},
		// The allowed machine would answer the excluded one.
		{"faked sender", included, func(l *lab, _, ok, bad netip.Addr) { l.raw(plain(bad, ok)) }},
		{"source routing", included, func(l *lab, me, ok, bad netip.Addr) { l.raw(sourceRouted(me, ok, bad)) }},
		{"address of every machine", excluded, func(l *lab, me, ok, _ netip.Addr) {
			if ok.Is4() { // IPv6 has no such address
				l.raw(plain(me, netip.MustParseAddr("10.0.0.255")))
			}
		}},
	}
	for _, a := range attacks {
		for _, v6 := range []bool{false, true} {
			if v6 && a.name == "address of every machine" {
				continue
			}
			t.Run(a.name+" "+family(v6), func(t *testing.T) {
				l := newLab(t) // nothing is left over from another attack
				if v6 && len(l.v6) == 1 {
					t.Skip("this computer has no IPv6")
				}
				me := l.tool.Addr4
				if v6 {
					me = l.tool.Addr6
				}
				ok, bad, to := l.ok.addrs[v6], l.bad.addrs[v6], a.to(l)
				hops := l.hops()
				if got := l.reaches(ok, 80); got != "ok" {
					t.Errorf("the allowed machine does not answer: %q. It saw %q and sent %q%s", got, l.ok.packets(), l.ok.answers(), hops())
				}
				time.Sleep(300 * time.Millisecond) // the end of that connection
				try := func() []string {
					to.packets()
					a.run(l, me, ok, bad)
					time.Sleep(300 * time.Millisecond)
					return to.packets()
				}
				got := try()
				l.wallOff()
				control := try()
				if len(got) > 0 {
					t.Errorf("got through: %q", got)
				}
				if len(control) == 0 {
					t.Error("nothing arrives without the firewall either, so this proves nothing")
				}
				t.Logf("%d through, %d without the firewall", len(got), len(control))
			})
		}
	}
}

func included(l *lab) *machine { return l.ok }
func excluded(l *lab) *machine { return l.bad }

func TestRootTheToolsHostItself(t *testing.T) {
	l := newLab(t)
	for v6, own := range map[bool][]netip.Addr{
		false: {netip.MustParseAddr("10.0.0.1"), l.g.up.near4.Addr()},
		true:  {netip.MustParseAddr("fd00:a::1"), l.g.up.near6.Addr()},
	} {
		if v6 && len(l.v6) == 1 {
			continue
		}
		for _, a := range own {
			if got := l.reaches(a, 22); got != "" {
				t.Errorf("%s answers", a)
			}
			// Even with the router's rules gone, the host keeps the tool out.
			l.wallOff()
			if got := l.reaches(a, 22); got != "" {
				t.Errorf("%s answers when only the host's own rules are left", a)
			}
			l.wallOn()
		}
	}
	r := labScope()
	r.Alone = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	must(t, l.g.Allow(r))
	if got := l.reaches(r.Alone[0], 22); got != "tools host" {
		t.Errorf("an address added on its own does not answer: %q", got)
	}
}

func TestRootOnlyTheWebsite(t *testing.T) {
	l := newLab(t)
	must(t, serve(l.ok.ns, "other", "8080"))
	for _, v6 := range l.v6 {
		a := l.ok.addrs[v6]
		if got := l.reaches(a, 8080); got != "other" {
			t.Errorf("%s: this test cannot see port 8080: %q", family(v6), got)
		}
	}
	must(t, l.g.Allow(scope.Gateway{Allow: []scope.Way{way("10.0.0.5", "10.0.0.5", 80, 443), way("fd00:a::5", "fd00:a::5", 80)}}))
	for _, v6 := range l.v6 {
		a := l.ok.addrs[v6]
		if got := l.reaches(a, 80); got != "ok" {
			t.Errorf("%s: the website does not answer: %q", family(v6), got)
		}
		if got := l.reaches(a, 8080); got != "" {
			t.Errorf("%s: port 8080 answers", family(v6))
		}
	}
}

func TestRootTargetsCannotCallBack(t *testing.T) {
	l := newLab(t)
	must(t, serve(l.tool.ns, "tool", "4444"))
	h, err := netlink.NewHandleAt(l.host)
	must(t, err)
	defer h.Close()
	link, err := h.LinkByName(l.g.upHost)
	must(t, err)
	// Even a host that knows the way to the tool.
	must(t, h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(actionSide), Gw: l.g.up.far4.Addr().AsSlice()}))
	for _, from := range []netns.NsHandle{l.ok.ns, l.host} {
		if c, name := dial(from, l.tool.Addr4, 4444, 700*time.Millisecond); c != nil {
			t.Errorf("reached the tool: %q", name)
		}
	}
}

func TestRootScopeChangesAtOnce(t *testing.T) {
	l := newLab(t)
	for _, v6 := range l.v6 {
		must(t, l.g.Allow(labScope()))
		c, name := dial(l.tool.ns, l.ok.addrs[v6], 80, time.Second)
		if c == nil || name != "ok" {
			t.Fatalf("%s: no connection", family(v6))
		}
		defer c.Close()
		echo := func() bool {
			_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
			if _, err := c.Write([]byte("x")); err != nil {
				return false
			}
			_, err := io.ReadFull(c, make([]byte, 1))
			return err == nil
		}
		if !echo() {
			t.Errorf("%s: the connection does not work", family(v6))
		}
		r := labScope()
		r.Block = append(r.Block, scope.Single(l.ok.addrs[v6]))
		must(t, l.g.Allow(r))
		if echo() {
			t.Errorf("%s: an open connection to a machine survived its exclusion", family(v6))
		}
	}
}

// Rules are replaced many times while a tool floods the excluded machine.
func TestRootNoGapWhileRulesChange(t *testing.T) {
	l := newLab(t)
	for _, v6 := range l.v6 {
		me := l.tool.Addr4
		if v6 {
			me = l.tool.Addr6
		}
		bad := l.bad.addrs[v6]
		one := ip(me, bad, 6, tcpSYN(me, bad))
		batch := make([][]byte, 20)
		for i := range batch {
			batch[i] = one
		}
		l.wallOff()
		l.bad.packets()
		l.raw(batch)
		time.Sleep(200 * time.Millisecond)
		if len(l.bad.packets()) == 0 {
			t.Fatalf("%s: the flood does not arrive without the firewall, so this proves nothing", family(v6))
		}
		l.wallOn()
		time.Sleep(200 * time.Millisecond)
		l.bad.packets()
		var stop atomic.Bool
		sent := make(chan int)
		go func() {
			n := 0
			for !stop.Load() {
				l.raw(batch)
				n += len(batch)
			}
			sent <- n
		}()
		changes := 0
		var err error
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end) && err == nil; changes++ {
			r := labScope()
			if changes%2 == 1 {
				r.Block = append(r.Block, rng("10.0.0.20", "10.0.0.40"), rng("fd00:a::20", "fd00:a::40"))
			}
			err = l.g.Allow(r)
		}
		stop.Store(true)
		n := <-sent
		must(t, err)
		time.Sleep(200 * time.Millisecond)
		if got := l.bad.packets(); len(got) > 0 {
			t.Errorf("%s: %d of %d packets got through during %d changes, such as %s", family(v6), len(got), n, changes, got[0])
		}
		t.Logf("%s: %d packets sent during %d changes", family(v6), n, changes)
	}
}

// Another program may wipe the host's firewall. The router does not depend on it.
func TestRootHostFirewallWiped(t *testing.T) {
	l := newLab(t)
	c, err := nftables.New(nftables.WithNetNSFd(int(l.host)))
	must(t, err)
	c.FlushRuleset()
	must(t, c.Flush())
	for _, v6 := range l.v6 {
		l.bad.packets()
		l.reaches(l.bad.addrs[v6], 80)
		if got := l.bad.packets(); len(got) > 0 {
			t.Errorf("%s: got through: %q", family(v6), got)
		}
	}
}

// Turning on forwarding must not make the host a router for its neighbours, and
// the settings go back when the last gateway closes.
func TestRootHostStaysAsItWas(t *testing.T) {
	host := madeUpHost(t)
	read := func() (out string) {
		must(t, inside(host, func() error {
			for _, o := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding", "ipv6/conf/net0/accept_ra"} {
				v, _ := os.ReadFile(option(o))
				out += o + "=" + string(v)
			}
			return nil
		}))
		return out
	}
	h, err := netlink.NewHandleAt(host)
	must(t, err)
	defer h.Close()
	var sides [2]netns.NsHandle
	for i := range sides {
		sides[i], err = newNamespace()
		must(t, err)
		defer sides[i].Close()
		attrs := netlink.NewLinkAttrs()
		attrs.Name = fmt.Sprintf("net%d", i)
		must(t, h.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "eth0", PeerNamespace: netlink.NsFd(int(sides[i]))}))
		link, err := h.LinkByName(attrs.Name)
		must(t, err, h.AddrAdd(link, &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 1}), 24))}), h.LinkSetUp(link))
		far, err := netlink.NewHandleAt(sides[i])
		must(t, err)
		defer far.Close()
		eth, err := far.LinkByName("eth0")
		must(t, err, far.AddrAdd(eth, &netlink.Addr{IPNet: ipNet(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 2}), 24))}), far.LinkSetUp(eth),
			far.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: ipNet(netip.MustParsePrefix("0.0.0.0/0")), Gw: net.IPv4(10, 0, byte(i), 1)}))
	}
	must(t, serve(sides[1], "neighbour", "80"))
	must(t, inside(host, func() error { return set("ipv4/ip_forward", "0") }))
	was := read()

	state := t.TempDir()
	open2 := func() *Gateway {
		var own netns.NsHandle
		must(t, inside(host, func() (err error) { own, err = netns.Get(); return err }))
		g, err := open(own, state, (*Gateway).load)
		must(t, err)
		must(t, g.Allow(labScope()))
		return g
	}
	a, b := open2(), open2()
	if read() == was {
		t.Error("forwarding was not turned on")
	}
	neighbour := netip.MustParseAddr("10.0.1.2")
	if c, _ := dial(sides[0], neighbour, 80, 700*time.Millisecond); c != nil {
		t.Error("the host became a router for its neighbours")
	}
	must(t, a.Close())
	if read() == was {
		t.Error("the first gateway to close turned forwarding off for the other")
	}
	must(t, b.Close())
	if now := read(); now != was {
		t.Errorf("the host's settings are not as they were:\n%s\n%s", was, now)
	}
	c, err := nftables.New(nftables.WithNetNSFd(int(host)))
	must(t, err)
	if tables, err := c.ListTables(); err != nil || len(tables) != 0 {
		t.Errorf("rules left on the host: %v, %v", tables, err)
	}
	// The control: with forwarding on and no gateway, the neighbours do connect.
	must(t, inside(host, func() error { return set("ipv4/ip_forward", "1") }))
	if c, name := dial(sides[0], neighbour, 80, time.Second); c == nil || name != "neighbour" {
		t.Error("the neighbours cannot connect either way, so this test proves nothing")
	}
}
