// Package gateway builds the private networks that tools run in.
//
//	action namespace ──▶ router namespace ──▶ host network
//	one tool             all rules
//
// The runner is the only thing that holds the namespaces: they have no names
// and no files. When the runner ends, however that happens, the kernel removes
// the router with its cables, and traffic stops. See docs/02-safety.md.
package gateway

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

// Rogue's own cables use a range that is set aside for test equipment, so a
// client's network is very unlikely to use it too.
var (
	hostSide   = netip.MustParsePrefix("198.18.0.0/16") // router to host
	actionSide = netip.MustParsePrefix("198.19.0.0/16") // action to router
)

// cable is the addresses of the two ends of a cable.
type cable struct {
	near4, far4 netip.Prefix // near is the end closer to the host
	near6, far6 netip.Prefix
}

// maxActions is how many cables fit in actionSide.
const maxActions = 1 << 14

// cable4 returns the usable pair of the nth block of four addresses.
func cable4(in netip.Prefix, n uint32) (near, far netip.Prefix) {
	base := in.Addr().As4()
	at := binary.BigEndian.Uint32(base[:]) + n*4
	addr := func(i uint32) netip.Prefix {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], at+i)
		return netip.PrefixFrom(netip.AddrFrom4(b), 30)
	}
	return addr(1), addr(2)
}

// site is a random private IPv6 range (RFC 4193). Each cable gets one /64.
type site [6]byte

func newSite(random io.Reader) (site, error) {
	s := site{0xfd}
	_, err := io.ReadFull(random, s[1:])
	return s, err
}

func (s site) cable6(n uint16) (near, far netip.Prefix) {
	addr := func(last byte) netip.Prefix {
		var b [16]byte
		copy(b[:], s[:])
		binary.BigEndian.PutUint16(b[6:], n)
		b[15] = last
		return netip.PrefixFrom(netip.AddrFrom16(b), 64)
	}
	return addr(1), addr(2)
}

// uplink picks the cable to the host. It avoids everything the host already
// uses, including the cables of other workspaces, and everything in scope.
func uplink(random io.Reader, s site, taken []netip.Prefix) (cable, error) {
	var c cable
	c.near6, c.far6 = s.cable6(0)
	for range 1000 {
		var b [2]byte
		if _, err := io.ReadFull(random, b[:]); err != nil {
			return cable{}, err
		}
		c.near4, c.far4 = cable4(hostSide, uint32(binary.BigEndian.Uint16(b[:]))%maxActions)
		if !overlaps(taken, c.near4) && !overlaps(taken, c.near6) {
			return c, nil
		}
	}
	return cable{}, errors.New("this host has no free addresses for the gateway")
}

func overlaps(all []netip.Prefix, p netip.Prefix) bool {
	for _, t := range all {
		// A default route covers everything and takes nothing.
		if t.Bits() > 0 && t.Overlaps(p) {
			return true
		}
	}
	return false
}

// actionCable is the cable of the nth action, which starts at 1.
func (s site) actionCable(n int) (cable, error) {
	if n < 1 || n >= maxActions {
		return cable{}, errors.New("this workspace has run too many actions. Close it and open it again")
	}
	var c cable
	c.near4, c.far4 = cable4(actionSide, uint32(n))
	c.near6, c.far6 = s.cable6(uint16(n))
	return c, nil
}
