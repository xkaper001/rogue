//go:build !linux

package gateway

import (
	"context"
	"errors"
	"net/netip"

	"github.com/xkaper001/rogue/internal/scope"
)

// Gateway needs Linux. See gateway_linux.go.
type Gateway struct{}

// Namespace needs Linux.
type Namespace struct{}

var errNoLinux = errors.New("the gateway needs Linux")

// Open always fails here.
func Open() (*Gateway, error) { return nil, errNoLinux }

// Tidy has nothing to do here.
func Tidy(string) error { return nil }

// Name is empty here.
func (*Gateway) Name() string { return "" }

// Note is empty here.
func (*Gateway) Note() string { return "" }

// Allow always fails here.
func (*Gateway) Allow(scope.Gateway) error { return errNoLinux }

// Attach always fails here.
func (*Gateway) Attach(int) (*Namespace, error) { return nil, errNoLinux }

// Lost never happens here.
func (*Gateway) Lost() <-chan struct{} { return nil }

// Close has nothing to do here.
func (*Gateway) Close() error { return nil }

// StartNames always fails here.
func (*Gateway) StartNames(uint32, string) error { return errNoLinux }

// NamesProcess always fails here.
func NamesProcess(_, _ string) error { return errNoLinux }

// NameServer is not valid here.
func (*Namespace) NameServer() (none netip.Addr) { return none }

// Blocked is empty here.
func (*Namespace) Blocked() ([]Blocked, bool, error) { return nil, false, errNoLinux }

// Found is empty here.
func (*Namespace) Found() []Found { return nil }

// Enter always fails here.
func (*Namespace) Enter() error { return errNoLinux }

// Close has nothing to do here.
func (*Namespace) Close() error { return nil }

// OpenTunnel always fails here.
func (*Gateway) OpenTunnel(Tunnel, bool, uint32) error { return errNoLinux }

// RouteTunnel always fails here.
func (*Gateway) RouteTunnel([]netip.Addr, []netip.Prefix) error { return errNoLinux }

// CloseTunnel has nothing to do here.
func (*Gateway) CloseTunnel() error { return nil }

// LookUp always fails here.
func (*Gateway) LookUp(context.Context, string) (scope.Lookup, error) {
	return scope.Lookup{}, errNoLinux
}

// InRouter always fails here.
func (*Gateway) InRouter(func() error) error { return errNoLinux }
