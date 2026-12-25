//go:build !linux

package gateway

import (
	"errors"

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

// Allow always fails here.
func (*Gateway) Allow(scope.Gateway) error { return errNoLinux }

// Attach always fails here.
func (*Gateway) Attach() (*Namespace, error) { return nil, errNoLinux }

// Lost never happens here.
func (*Gateway) Lost() <-chan struct{} { return nil }

// Close has nothing to do here.
func (*Gateway) Close() error { return nil }

// Enter always fails here.
func (*Namespace) Enter() error { return errNoLinux }

// Close has nothing to do here.
func (*Namespace) Close() error { return nil }
