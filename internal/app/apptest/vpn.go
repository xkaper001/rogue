package apptest

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// Tunnel is the made-up VPN of a tools host.
type Tunnel struct {
	Answer runner.VPNState // how it is once someone connected

	mu     sync.Mutex
	now    runner.VPNState
	tell   func(runner.VPNState)
	Orders []runner.VPN
}

// Is changes how the VPN is doing.
func (v *Tunnel) Is(st runner.VPNState) {
	v.mu.Lock()
	v.now = st
	tell := v.tell
	v.mu.Unlock()
	if tell != nil {
		tell(st)
	}
}

// Connect does what the test said.
func (v *Tunnel) Connect(o runner.VPN) error {
	v.mu.Lock()
	v.Orders = append(v.Orders, o)
	answer := v.Answer
	v.mu.Unlock()
	if answer.State != "" {
		go v.Is(answer)
	}
	return nil
}

// Disconnect turns it off.
func (v *Tunnel) Disconnect() error {
	go v.Is(runner.VPNState{State: runner.VPNOff})
	return nil
}

// WatchVPN remembers whom to tell.
func (v *Tunnel) WatchVPN(f func(runner.VPNState)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tell = f
}

// VPN is how it is now.
func (v *Tunnel) VPN() runner.VPNState {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.now
}

// Drop is what happens when the server stops answering.
func (v *Tunnel) Drop() {
	v.Is(runner.VPNState{State: runner.VPNRetrying, Reason: "the server stopped answering"})
}

// WrongLogin is how a server answers a wrong password.
var WrongLogin = runner.VPNState{State: runner.VPNDown, Reason: "the server did not accept the user name or password", Login: true}

// UpVPN is a VPN that works.
func UpVPN(since time.Time) runner.VPNState {
	return runner.VPNState{State: runner.VPNUp, Since: since, Addresses: []netip.Addr{netip.MustParseAddr("10.10.14.37")},
		Reaches: []netip.Prefix{netip.MustParsePrefix("10.10.10.0/24"), netip.MustParsePrefix("10.10.11.0/24")},
		Names:   []netip.Addr{netip.MustParseAddr("10.10.10.2")}, Log: []string{"TLS: Initial packet", "Initialization Sequence Completed"}}
}

func (l *hostLink) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	return l.h.w.Lookup(ctx, name)
}
