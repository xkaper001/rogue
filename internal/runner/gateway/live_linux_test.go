package gateway

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// These tests build networks as root. They run only on the throwaway machines
// that check every push, inside a made-up host, and contact nothing.
func root(t *testing.T) {
	t.Helper()
	if os.Getenv("ROGUE_LIVE_TESTS") != "1" || os.Getenv("CI") != "true" || os.Geteuid() != 0 {
		t.Skip("builds networks as root, so it runs only in the automatic checks")
	}
}

func TestMain(m *testing.M) {
	// A second copy of this program that holds a gateway until it is killed.
	if len(os.Args) == 2 && os.Args[1] == "hold" {
		g, err := Open()
		if err == nil {
			_, err = g.Attach(0)
		}
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("ready")
		time.Sleep(time.Minute)
		os.Exit(1)
	}
	// The gateway starts its name server from its own program, which here is this one.
	if len(os.Args) == 5 && os.Args[2] == "names" {
		if err := NamesProcess(os.Args[3], os.Args[4]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// madeUpHost is a namespace that stands in for the tools host.
func madeUpHost(t *testing.T) netns.NsHandle {
	t.Helper()
	root(t)
	ns, err := newNamespace()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ns.Close() })
	return ns
}

func openOn(t *testing.T, host netns.NsHandle, load func(*Gateway) error) (*Gateway, error) {
	t.Helper()
	var own netns.NsHandle
	if err := inside(host, func() (err error) { own, err = netns.Get(); return err }); err != nil {
		t.Fatal(err)
	}
	return open(own, t.TempDir(), load)
}

func links(t *testing.T, ns netns.NsHandle) (names []string) {
	t.Helper()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	all, err := h.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range all {
		// Some kernels put unused tunnel devices in every namespace.
		if l.Type() == "veth" {
			names = append(names, l.Attrs().Name)
		}
	}
	return names
}

func TestRootBuildsAndRemoves(t *testing.T) {
	host := madeUpHost(t)
	g, err := openOn(t, host, (*Gateway).load)
	if err != nil {
		t.Fatal(err)
	}
	a, err1 := g.Attach(0)
	b, err2 := g.Attach(0)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	if a.Addr4 == b.Addr4 || a.Addr6 == b.Addr6 {
		t.Errorf("two actions share an address: %+v %+v", a, b)
	}
	if got := links(t, host); len(got) != 1 || !strings.HasPrefix(got[0], hostPrefix) {
		t.Errorf("on the host: %v", got)
	}
	if got := links(t, g.router); len(got) != 3 {
		t.Errorf("in the router: %v", got)
	}
	if got := links(t, a.ns); len(got) != 1 || got[0] != actionName {
		t.Errorf("in the action: %v", got)
	}
	if err := a.Close(); err != nil {
		t.Error(err)
	}
	if got := links(t, g.router); len(got) != 2 {
		t.Errorf("after one action ended: %v", got)
	}
	if err := g.Close(); err != nil {
		t.Error(err)
	}
	if got := links(t, host); len(got) != 0 {
		t.Errorf("left on the host: %v", got)
	}
	if err := b.Close(); err != nil { // after its router
		t.Error(err)
	}
	if _, err := g.Attach(0); err == nil {
		t.Error("attached to a closed gateway")
	}
}

func TestRootTwoWorkspacesAtOnce(t *testing.T) {
	host := madeUpHost(t)
	var ups []cable
	for range 2 {
		g, err := openOn(t, host, (*Gateway).load)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		ups = append(ups, g.up)
	}
	if ups[0].near4.Overlaps(ups[1].near4) || ups[0].near6.Overlaps(ups[1].near6) {
		t.Errorf("two workspaces share addresses: %+v", ups)
	}
}

// Nothing may connect a router whose rules did not load.
func TestRootNoRulesNoCable(t *testing.T) {
	host := madeUpHost(t)
	if g, err := openOn(t, host, func(g *Gateway) error {
		if got := links(t, g.router); len(got) != 0 {
			t.Errorf("the router had a cable before its rules: %v", got)
		}
		return errors.New("no rules")
	}); err == nil {
		t.Errorf("opened %+v", g)
	}
	if got := links(t, host); len(got) != 0 {
		t.Errorf("left on the host: %v", got)
	}
}

// The router must refuse to pass anything on until the scope says otherwise.
// Without its rules the same packet must arrive, or this test proves nothing.
func TestRootNothingPassesYet(t *testing.T) {
	host := madeUpHost(t)
	g, err := openOn(t, host, (*Gateway).load)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	a, err := g.Attach(0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	h, err := netlink.NewHandleAt(host)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// The way back, which the host does not have by itself.
	link, err := h.LinkByName(g.upHost)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(actionSide), Gw: g.up.far4.Addr().AsSlice()}); err != nil {
		t.Fatal(err)
	}
	var server net.PacketConn
	if err := inside(host, func() (err error) {
		server, err = net.ListenPacket("udp4", g.up.near4.Addr().String()+":0")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	arrives := func() bool {
		t.Helper()
		if err := inside(a.ns, func() error {
			c, err := net.Dial("udp4", server.LocalAddr().String())
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = c.Write([]byte("x"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		_, _, err := server.ReadFrom(make([]byte, 10))
		return err == nil
	}
	if arrives() {
		t.Error("a packet got through")
	}
	c, err := nftables.New(nftables.WithNetNSFd(int(g.router)))
	if err != nil {
		t.Fatal(err)
	}
	c.FlushRuleset()
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if !arrives() {
		t.Error("nothing arrives without rules either, so this test cannot see a leak")
	}
}

func TestRootKilledRunnerLeavesNothing(t *testing.T) {
	host := madeUpHost(t)
	var cmd *exec.Cmd
	var out *bufio.Scanner
	if err := inside(host, func() error {
		cmd = exec.Command("/proc/self/exe", "hold")
		pipe, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		out = bufio.NewScanner(pipe)
		return cmd.Start()
	}); err != nil {
		t.Fatal(err)
	}
	if !out.Scan() || out.Text() != "ready" {
		t.Fatalf("it did not start: %s", out.Text())
	}
	if got := links(t, host); len(got) != 1 {
		t.Fatalf("on the host: %v", got)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	for end := time.Now().Add(20 * time.Second); len(links(t, host)) > 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("left on the host: %v", links(t, host))
		}
	}
}
