package runner

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

func someKey(b byte) string { return base64.StdEncoding.EncodeToString(slices.Repeat([]byte{b}, 32)) }

func someVPN(t *testing.T) VPN {
	t.Helper()
	f, err := vpn.Read([]byte("[Interface]\nPrivateKey="+someKey(1)+"\nAddress=10.9.0.2/24\n[Peer]\nPublicKey="+someKey(2)+"\nAllowedIPs=10.0.0.0/8\nEndpoint=192.0.2.1:51820\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return VPN{Profile: f.Profile, Secrets: f.Secrets, Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:51820")}}
}

func TestHostileVPNsAreRefused(t *testing.T) {
	good := someVPN(t)
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*VPN){
		"no key":              func(v *VPN) { v.Secrets = nil },
		"no server":           func(v *VPN) { v.Servers = nil },
		"this computer":       func(v *VPN) { v.Servers = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:22")} },
		"everyone":            func(v *VPN) { v.Servers = []netip.AddrPort{netip.MustParseAddrPort("224.0.0.1:22")} },
		"a local name server": func(v *VPN) { v.Names = []netip.Addr{netip.MustParseAddr("127.0.0.53")} },
		"an unknown option": func(v *VPN) {
			v.Profile = vpn.Profile{Kind: vpn.OpenVPN, Servers: v.Profile.Servers, Options: [][]string{{"client"}, {"up", "/bin/x"}}}
		},
		"two lines": func(v *VPN) { v.Secrets = vpn.Secrets{vpn.PrivateKey: someKey(1), vpn.User: "a\nb"} },
	} {
		v := someVPN(t)
		change(&v)
		if v.check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if (*VPN)(nil).check() == nil {
		t.Error("nothing was accepted")
	}
}

// drive is a made-up VPN that a test moves by hand.
type drive struct {
	mu   sync.Mutex
	say  func(VPNState)
	end  chan error
	runs int
}

func (d *drive) run(ctx context.Context, _ *VPN, say func(VPNState)) error {
	d.mu.Lock()
	d.say, d.end = say, make(chan error)
	d.runs++
	end := d.end
	d.mu.Unlock()
	select {
	case err := <-end:
		return err
	case <-ctx.Done():
		return nil
	}
}

func (d *drive) is(state string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.say(VPNState{State: state, Addresses: []netip.Addr{netip.MustParseAddr("10.9.0.2")}})
}

func TestWhatRunsStopsWithTheVPN(t *testing.T) {
	d := &drive{}
	g := &fakeGate{lost: make(chan struct{})}
	h := staying(t, t.TempDir(), func(s *server) { s.gate, s.vpn.drive = g, d.run })
	c, n := h.join()
	var mu sync.Mutex
	var heard []string
	c.WatchVPN(func(st VPNState) {
		mu.Lock()
		defer mu.Unlock()
		heard = append(heard, st.State)
	})
	is := func(want string) func() bool { return func() bool { return c.VPN().State == want } }
	if got := c.VPN().State; got != VPNOff {
		t.Errorf("at first it is %q", got)
	}
	only := scope.Gateway{OnlyVPN: true}
	if err := c.Allow(ctx, Allow{Number: 1, Scope: only}); err != nil {
		t.Fatal(err)
	}
	st := Start{Argv: []string{"true"}, TimeLimit: time.Minute, Allow: &Allow{Number: 1, Scope: only}}
	refused := func(id string) {
		t.Helper()
		_, err := c.Run(ctx, id, st, discard{}, discard{}, nil)
		var e *Error
		if !errors.As(err, &e) || e.Code != "no_vpn" {
			t.Errorf("%s started without the VPN: %v", id, err)
		}
	}
	refused("before")
	if err := c.Connect(someVPN(t)); err != nil {
		t.Fatal(err)
	}
	until(t, "connecting", is(VPNConnecting))
	refused("connecting")
	until(t, "the made-up VPN runs", func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.say != nil })
	d.is(VPNUp)
	until(t, "up", is(VPNUp))

	// Two that run: one may contact something, the other only shows its version.
	stops := map[string]chan error{"scan": make(chan error, 1), "version": make(chan error, 1)}
	h.mu.Lock()
	for id, ch := range stops {
		ctx, cancel := context.WithCancelCause(ctx)
		h.actions[id] = &running{cancel: cancel, reaches: id == "scan"}
		go func() { <-ctx.Done(); ch <- context.Cause(ctx) }()
	}
	h.mu.Unlock()
	d.is(VPNRetrying)
	select {
	case why := <-stops["scan"]:
		if why.Error() != NoVPN {
			t.Errorf("stopped because of %v", why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the scan goes on without its VPN")
	}
	if len(stops["version"]) > 0 {
		t.Error("a tool that reaches nothing was stopped")
	}
	h.mu.Lock()
	clear(h.actions)
	h.mu.Unlock()
	refused("retrying")

	// Rogue hears about it after it was away.
	n.set(false)
	until(t, "away", func() bool { return !c.Up() })
	d.is(VPNUp)
	n.set(true)
	until(t, "up again", is(VPNUp))
	d.end <- errLogin
	until(t, "down", is(VPNDown))
	if got := c.VPN(); !got.Login || got.Reason == "" {
		t.Errorf("%+v", got)
	}
	refused("down")
	// The operator allows working without it.
	if err := c.Allow(ctx, Allow{Number: 2, Scope: scope.Gateway{}}); err != nil {
		t.Fatal(err)
	}
	st.Allow = &Allow{Number: 2}
	if _, err := c.Run(ctx, "lifted", st, discard{}, discard{}, nil); err == nil || strings.Contains(err.Error(), "VPN") {
		t.Errorf("%v", err)
	}
	mu.Lock()
	if want := []string{VPNConnecting, VPNUp, VPNRetrying, VPNUp, VPNDown}; !slices.Equal(heard, want) {
		t.Errorf("heard %v", heard)
	}
	mu.Unlock()
	if err := c.Connect(someVPN(t)); err != nil {
		t.Fatal(err)
	}
	until(t, "connecting again", is(VPNConnecting))
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
	until(t, "off", is(VPNOff))
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	h.over()
	if !g.closed || d.runs != 2 {
		t.Errorf("closed %v, ran %d times", g.closed, d.runs)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func TestFollowOpenVPN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := make(chan string)
		var said []VPNState
		connects := 0
		done := make(chan error, 1)
		go func() {
			done <- followOpenVPN(t.Context(), lines, func(st VPNState) { said = append(said, st) }, func(*VPNState) error { connects++; return nil })
		}()
		lines <- "OpenVPN 2.6.12 x86_64-pc-linux-gnu"
		lines <- "PUSH: Received control message: 'PUSH_REPLY,route 10.10.10.0 255.255.255.0,push-continuation 2'"
		lines <- "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.10.10.3,ifconfig 10.10.14.37 255.255.254.0,push-continuation 1'"
		lines <- "Initialization Sequence Completed"
		lines <- "[server] Inactivity timeout (--ping-restart), restarting"
		lines <- "SIGUSR1[soft,ping-restart] received, process restarting"
		lines <- "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.10.14.99 255.255.254.0'"
		lines <- "Initialization Sequence Completed"
		lines <- "SIGUSR1[soft,ping-restart] received, process restarting"
		lines <- "TLS Error: TLS key negotiation failed to occur within 60 seconds"
		time.Sleep(laterTry - 2*time.Second)
		if len(done) > 0 {
			t.Fatal("it gave up too early")
		}
		time.Sleep(4 * time.Second)
		if err := <-done; err == nil || !strings.Contains(err.Error(), "TLS key negotiation") {
			t.Errorf("%v", err)
		}
		var states, at []string
		for _, s := range said {
			states, at = append(states, s.State), append(at, s.Addresses[0].String())
		}
		if !slices.Equal(states, []string{VPNUp, VPNRetrying, VPNUp, VPNRetrying}) || at[0] != "10.10.14.37" || at[2] != "10.10.14.99" || connects != 2 {
			t.Errorf("%v at %v, connected %d times", states, at, connects)
		}
		if len(said[0].Reaches) != 1 || len(said[0].Names) != 1 || len(said[2].Names) != 0 {
			t.Errorf("%+v", said)
		}
	})
	for line, want := range map[string]error{"AUTH: Received control message: AUTH_FAILED": errLogin, "AUTH: Received control message: AUTH_FAILED,CRV1:R,E:x": nil, "Initialization Sequence Completed": nil} {
		lines := make(chan string, 1)
		lines <- line
		err := followOpenVPN(t.Context(), lines, func(VPNState) {}, func(*VPNState) error { return nil })
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%q: %v", line, err)
		}
	}
}
