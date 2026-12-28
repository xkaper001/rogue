package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/xkaper001/rogue/internal/engine"
)

// ErrVPNNotKept means that the workspace was made, and its VPN was not saved.
var ErrVPNNotKept = errors.New("the workspace is there, but its VPN could not be saved")

// CanVPN reports whether a new workspace could have a VPN, and if not, why.
func (a *App) CanVPN() (can bool, why string) {
	if a.defaultHost() != "" {
		return true, ""
	}
	return a.Options.Gateway()
}

// CreateWithVPN makes the workspace together with its VPN. f is the file that
// the draft names, as it was read. It connects to nothing.
func (a *App) CreateWithVPN(ctx context.Context, d Draft, f *VPNFile, password string) (dir string, err error) {
	if d.VPN == nil {
		return a.Create(ctx, d)
	}
	switch {
	case f == nil:
		return "", errors.New("the VPN file was not read")
	case f.Login && (d.VPN.User == "" || password == ""):
		return "", errors.New("the VPN needs a user name and a password")
	}
	names, err := ParseNames(d.VPN.Names)
	if err != nil {
		return "", err
	}
	return a.createWith(ctx, d, func(dir string) error {
		e, err := engine.Open(ctx, dir, a.WithHosts(a.Options, func() bool { return false }))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrVPNNotKept, err)
		}
		if err := errors.Join(a.KeepVPN(ctx, e, dir, f, names, d.VPN.User, password), e.Close()); err != nil {
			return fmt.Errorf("%w: %w", ErrVPNNotKept, err)
		}
		return nil
	})
}
