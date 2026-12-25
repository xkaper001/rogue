package gateway

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/scope"
)

func TestRootNotesWhatItStops(t *testing.T) {
	l := newLab(t)
	r := labScope()
	r.Allow = append(r.Allow, way("192.0.2.5", "192.0.2.5", 80))
	must(t, l.g.Allow(r))
	other, err := l.g.Attach(0)
	must(t, err)
	defer other.Close()

	me, bad := l.tool.Addr4, l.bad.addrs[false]
	syn := func(to netip.Addr, port uint16) []byte {
		p := tcpSYN(me, to)
		p[2], p[3] = byte(port>>8), byte(port)
		return ip(me, to, unix.IPPROTO_TCP, p)
	}
	var packets [][]byte
	for port := uint16(20); port <= 30; port++ {
		packets = append(packets, syn(bad, port), syn(bad, port))
	}
	packets = append(packets, syn(bad, 80), syn(netip.MustParseAddr("192.0.2.5"), 80), syn(netip.MustParseAddr("192.0.2.5"), 81),
		syn(l.ok.addrs[false], 80), syn(netip.MustParseAddr("203.0.113.9"), 443),
		ip(me, bad, unix.IPPROTO_ICMP, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}))
	want := []string{"10.0.0.10 (icmp)", "10.0.0.10 ports 20-30/tcp", "10.0.0.10 port 80/tcp", "192.0.2.5 port 81/tcp", "203.0.113.9 port 443/tcp"}
	if len(l.v6) > 1 {
		packets = append(packets, ip(l.tool.Addr6, l.bad.addrs[true], unix.IPPROTO_TCP, tcpSYN(l.tool.Addr6, l.bad.addrs[true])))
		want = append(want, "fd00:a::10 port 80/tcp")
	}
	l.raw(packets)
	time.Sleep(200 * time.Millisecond)
	must(t, l.g.Allow(r)) // the notes outlive the rules

	list, more, err := l.tool.Blocked()
	must(t, err)
	var got []string
	for _, b := range list {
		got = append(got, fmt.Sprint(b))
	}
	if !slices.Equal(got, want) || more {
		t.Errorf("%q, %v", got, more)
	}
	if list, _, err := other.Blocked(); err != nil || len(list) != 0 {
		t.Errorf("another tool gets the blame: %v, %v", list, err)
	}
	if list, _, err := l.tool.Blocked(); err != nil || len(list) != 0 {
		t.Errorf("told twice: %v, %v", list, err)
	}
}

// A connection that was cut by a smaller scope is noted too.
func TestRootNotesACutConnection(t *testing.T) {
	l := newLab(t)
	c, _ := dial(l.tool.ns, l.ok.addrs[false], 80, time.Second)
	if c == nil {
		t.Fatal("no connection")
	}
	defer c.Close()
	r := labScope()
	r.Block = append(r.Block, scope.Single(l.ok.addrs[false]))
	must(t, l.g.Allow(r))
	_, _ = c.Write([]byte("x"))
	time.Sleep(200 * time.Millisecond)
	if list, _, err := l.tool.Blocked(); err != nil || len(list) != 1 || !list[0].Holds(l.ok.addrs[false], "tcp", 80) {
		t.Errorf("%v, %v", list, err)
	}
}
