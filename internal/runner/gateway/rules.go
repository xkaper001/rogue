package gateway

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/xkaper001/rogue/internal/scope"
)

// maxRules keeps a hostile message from filling the kernel with rules.
const maxRules = 4000

// check refuses rules that make no sense, or that the gateway could not keep
// to. They arrive in a message, so nothing about them is certain.
func check(r scope.Gateway) error {
	if len(r.Allow)+len(r.Block)+len(r.Alone) > maxRules {
		return errors.New("the scope has too many entries for the gateway")
	}
	plain := func(a netip.Addr) bool { return a.IsValid() && a.Zone() == "" && !a.Is4In6() }
	good := func(x scope.Range) error {
		if !plain(x.First) || !plain(x.Last) || x.First.BitLen() != x.Last.BitLen() || x.Last.Less(x.First) {
			return errors.New("the scope holds a range that makes no sense")
		}
		return nil
	}
	for _, w := range r.Allow {
		if err := good(w.Range); err != nil {
			return err
		}
		if len(w.Ports) > 100 {
			return errors.New("the scope lists too many ports")
		}
		for _, own := range []netip.Prefix{hostSide, actionSide} {
			if own.Contains(w.First) || own.Contains(w.Last) || w.Contains(own.Addr()) {
				return fmt.Errorf("the scope covers %s, which the gateway uses for its own cables", own)
			}
		}
	}
	for _, b := range r.Block {
		if err := good(b); err != nil {
			return err
		}
	}
	for _, a := range r.Alone {
		if !plain(a) {
			return errors.New("the scope holds an address that makes no sense")
		}
	}
	return nil
}

// needsV6 reports whether any IPv6 is allowed. If not, the host's IPv6 settings
// are left alone.
func needsV6(r scope.Gateway) bool {
	for _, w := range r.Allow {
		if w.First.Is6() {
			return true
		}
	}
	return false
}
