package gateway

import (
	"io"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// slow gives the lab a tool with a limit.
func (l *lab) slow(rate int) {
	l.t.Helper()
	must(l.t, l.tool.Close())
	tool, err := l.g.Attach(rate)
	must(l.t, err)
	l.tool = tool
}

func TestRootLimitSlowsAndDropsNothing(t *testing.T) {
	const rate, count = 100, 300
	for _, v6 := range []bool{false, true} {
		l := newLab(t)
		if v6 && len(l.v6) == 1 {
			t.Skip("this computer has no IPv6")
		}
		me := func() netip.Addr {
			if v6 {
				return l.tool.Addr6
			}
			return l.tool.Addr4
		}
		ok := l.ok.addrs[v6]
		flood := func() (took time.Duration, arrived int) {
			p := ip(me(), ok, unix.IPPROTO_UDP, udpTo(me(), ok)) // nothing answers this, so the tool adds nothing
			all := make([][]byte, count)
			for i := range all {
				all[i] = p
			}
			l.ok.packets()
			began := time.Now()
			l.raw(all)
			for last := time.Now(); time.Since(last) < 500*time.Millisecond; time.Sleep(20 * time.Millisecond) {
				if n := len(l.ok.packets()); n > 0 {
					arrived += n
					last = time.Now()
					took = last.Sub(began)
				}
			}
			return took, arrived
		}
		if took, n := flood(); n != count || took > time.Second {
			t.Errorf("%s: without a limit: %d packets in %s, so this proves nothing", family(v6), n, took)
		}
		l.slow(rate)
		took, n := flood()
		if want := time.Second * (count - burst) / rate; n != count || took < want*9/10 || took > want*3/2 {
			t.Errorf("%s: %d of %d packets in %s, want about %s", family(v6), n, count, took, want)
		}
	}
}

// Talking over an open connection is not a scan.
func TestRootLimitLetsConnectionsTalk(t *testing.T) {
	l := newLab(t)
	l.slow(50)
	for _, v6 := range l.v6 {
		c, name := dial(l.tool.ns, l.ok.addrs[v6], 80, 2*time.Second)
		if c == nil || name != "ok" {
			t.Fatalf("%s: no connection", family(v6))
		}
		began := time.Now()
		_ = c.SetDeadline(began.Add(20 * time.Second))
		const times = 200
		for range times {
			if _, err := c.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		_ = c.Close()
		if took := time.Since(began); took > 2*time.Second { // at 50 a second it would be 4 or more
			t.Errorf("%s: %d short messages took %s", family(v6), times, took)
		}
	}
}

// A large scan must not fill the host's table of connections.
func TestRootLimitOnOpenConnections(t *testing.T) {
	l := newLab(t)
	l.g.most = 20
	must(t, l.g.Allow(labScope()))
	var open int
	for range 30 {
		if c, _ := dial(l.tool.ns, l.ok.addrs[false], 80, 300*time.Millisecond); c != nil {
			defer c.Close()
			open++
		}
	}
	if open != 20 {
		t.Errorf("%d connections are open, want 20", open)
	}
}
