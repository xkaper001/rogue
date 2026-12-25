package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/xkaper001/rogue/internal/scope"
)

func TestRootNames(t *testing.T) {
	l := newLab(t)
	const user = 1879048999
	h, err := netlink.NewHandleAt(l.host)
	must(t, err)
	defer h.Close()
	lo, err := h.LinkByName("lo") // a host can always reach its own name server
	must(t, err, h.LinkSetUp(lo))
	var u *upstream
	must(t, inside(l.host, func() error { u = newUpstream(t, "10.0.0.1:53"); return nil }))
	l.g.resolv = filepath.Join(t.TempDir(), "resolv.conf")
	must(t, os.WriteFile(l.g.resolv, []byte("nameserver 10.0.0.1\n"), 0o600))
	server := l.tool.NameServer().String() + ":53"
	ask := func(network, name string) (code int) {
		t.Helper()
		code = -1
		_ = inside(l.tool.ns, func() error {
			a, err := askAt(network, server, asks(7, 1, name))
			if err == nil {
				code = int(a[3] & 15)
			}
			return err
		})
		return code
	}
	must(t, l.g.StartNames(user, t.TempDir()))
	r := labScope()
	r.Names = []scope.Name{{Host: "shop.test"}, {Host: "acme.test", Under: true}, {Host: "old.acme.test", Block: true}}
	must(t, l.g.Allow(r))

	for _, network := range []string{"udp", "tcp"} {
		if code := ask(network, "shop.test"); code != 0 || len(u.asked()) != 1 {
			t.Errorf("%s: a name in scope: %d", network, code)
		}
		for _, name := range []string{"evil.test", "old.acme.test", "secret.shop.test"} {
			if code, got := ask(network, name), u.asked(); code != refused || len(got) != 0 {
				t.Errorf("%s: %s: %d, passed on %q", network, name, code, got)
			}
		}
	}
	var found []string
	for _, f := range l.tool.Found() {
		found = append(found, f.Name+" "+f.Address.String())
	}
	if !slices.Equal(found, []string{"shop.test 10.0.0.7", "shop.test fd00::7"}) {
		t.Errorf("found %q", found)
	}

	// The process has no rights left.
	pid := namesPID(t, user)
	text, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	must(t, err)
	for _, want := range []string{"Uid:\t1879048999\t1879048999\t1879048999\t1879048999", "CapEff:\t0000000000000000", "CapPrm:\t0000000000000000", "NoNewPrivs:\t1"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the name server's process: no %q in %s", want, text)
		}
	}

	// Asking for names opens nothing else on the router.
	must(t, serve(l.g.router, "router", "2222"))
	if got := l.reaches(l.tool.NameServer(), 2222); got != "" {
		t.Errorf("the router answers a tool: %q", got)
	}

	// The host's name server is a machine like any other.
	r.Block = append(r.Block, rng("10.0.0.1", "10.0.0.1"))
	must(t, l.g.Allow(r))
	if code, got := ask("udp", "shop.test"), u.asked(); code != failed || len(got) != 0 {
		t.Errorf("asked an excluded name server: %d, %q", code, got)
	}

	p, err := os.FindProcess(pid)
	must(t, err, p.Kill())
	select {
	case <-l.g.Lost():
	case <-time.After(5 * time.Second):
		t.Error("nobody noticed that the name server is gone")
	}
	if err := l.g.Allow(r); err == nil {
		t.Error("the name server is gone, and a new scope was accepted")
	}
}

// namesPID finds the process that this test's gateway started.
func namesPID(t *testing.T, user uint32) int {
	t.Helper()
	all, err := filepath.Glob("/proc/[0-9]*/status")
	must(t, err)
	for _, name := range all {
		text, _ := os.ReadFile(name)
		if strings.Contains(string(text), fmt.Sprintf("Uid:\t%d\t", user)) {
			var pid int
			_, err := fmt.Sscanf(name, "/proc/%d/status", &pid)
			must(t, err)
			return pid
		}
	}
	t.Fatal("the name server does not run as its own user")
	return 0
}
