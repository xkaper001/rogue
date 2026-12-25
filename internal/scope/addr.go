// Package scope decides what may be tested. It is pure: it never looks up a
// name, reads a file or sends anything. Callers pass in what it needs to know.
package scope

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	// ErrNotAddress means the text is not an address in any known spelling.
	ErrNotAddress = errors.New("not an address")
	// ErrAmbiguous means tools read the text as different addresses, such as
	// 012.0.0.10, which is 10.0.0.10 to curl and 12.0.0.10 to nmap.
	ErrAmbiguous = errors.New("tools read this address differently")
)

// ParseAddr reads an address in any spelling the tools accept: the usual ones,
// shortened (10.10), one number (167772170) and hexadecimal (0x0a00000a).
func ParseAddr(s string) (netip.Addr, error) {
	if strings.Contains(s, ":") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Addr{}, ErrNotAddress
		}
		return a.WithZone("").Unmap(), nil
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, ErrNotAddress
	}
	var value uint64
	ambiguous := false
	for i, p := range parts {
		// The last part fills all the bytes that are left.
		bits := 8
		if i == len(parts)-1 {
			bits = 8 * (4 - i)
		}
		n, amb, err := parseNumber(p, bits)
		if err != nil {
			return netip.Addr{}, ErrNotAddress
		}
		ambiguous = ambiguous || amb
		value = value<<bits | n
	}
	if ambiguous {
		return netip.Addr{}, ErrAmbiguous
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), nil
}

func parseNumber(s string, bits int) (n uint64, ambiguous bool, err error) {
	if s == "" || strings.ContainsAny(s, "+-_") {
		return 0, false, ErrNotAddress
	}
	if len(s) > 2 && (s[:2] == "0x" || s[:2] == "0X") {
		n, err = strconv.ParseUint(s[2:], 16, bits)
		return n, false, err
	}
	n, err = strconv.ParseUint(s, 10, bits)
	return n, len(s) > 1 && s[0] == '0', err
}

// Range is every address from First to Last. Both have the same family.
type Range struct{ First, Last netip.Addr }

// Single returns the range holding only a.
func Single(a netip.Addr) Range { return Range{a, a} }

func (r Range) String() string {
	if r.First == r.Last {
		return r.First.String()
	}
	return r.First.String() + "-" + r.Last.String()
}

// ParseCIDR reads address/bits. Bits below the mask are ignored, as tools do.
func ParseCIDR(s string) (Range, error) {
	base, bitText, ok := strings.Cut(s, "/")
	if !ok {
		return Range{}, ErrNotAddress
	}
	a, err := ParseAddr(base)
	if err != nil {
		return Range{}, err
	}
	bits, err := strconv.Atoi(bitText)
	if err != nil || strconv.Itoa(bits) != bitText {
		return Range{}, fmt.Errorf("%q is not a range size", bitText)
	}
	if a.Is4() && strings.Contains(base, ":") {
		bits -= 96
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return Range{}, fmt.Errorf("%q is not a range size", bitText)
	}
	b := p.Addr().AsSlice()
	for i := range b {
		if hostBits := (i+1)*8 - bits; hostBits > 0 {
			b[i] |= byte(1<<min(hostBits, 8) - 1)
		}
	}
	last, _ := netip.AddrFromSlice(b)
	return Range{p.Addr(), last}, nil
}

// Addrs is a set of addresses: a Range or a Pattern.
type Addrs interface {
	// Overlaps reports whether any address is also in r.
	Overlaps(r Range) bool
	// Within reports whether every address is in one of the ranges.
	Within(ranges []Range) bool
	String() string
}

// Contains reports whether a is in the range.
func (r Range) Contains(a netip.Addr) bool {
	return a.BitLen() == r.First.BitLen() && r.First.Compare(a) <= 0 && a.Compare(r.Last) <= 0
}

// Overlaps implements Addrs.
func (r Range) Overlaps(o Range) bool { return r.Contains(o.First) || o.Contains(r.First) }

// Within implements Addrs.
func (r Range) Within(ranges []Range) bool {
	for _, m := range merge(ranges) {
		if m.Contains(r.First) && m.Contains(r.Last) {
			return true
		}
	}
	return false
}

// merge sorts ranges and joins those that touch or overlap.
func merge(ranges []Range) []Range {
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b Range) int { return a.First.Compare(b.First) })
	var out []Range
	for _, r := range sorted {
		if n := len(out); n > 0 && (out[n-1].Contains(r.First) || out[n-1].Last.Next() == r.First) {
			if out[n-1].Last.Less(r.Last) {
				out[n-1].Last = r.Last
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// Pattern is nmap's way of writing many IPv4 addresses, such as 10.0.0-3.1,5-9.
type Pattern struct {
	text   string
	octets [4][256]bool
}

func (p *Pattern) String() string { return p.text }

// ParsePattern reads an nmap octet pattern. It needs all four parts.
func ParsePattern(s string) (*Pattern, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return nil, ErrNotAddress
	}
	p := &Pattern{text: s}
	for i, part := range parts {
		for item := range strings.SplitSeq(part, ",") {
			lo, hi := item, item
			if item == "*" {
				lo, hi = "0", "255"
			} else if a, b, ok := strings.Cut(item, "-"); ok {
				lo, hi = a, b
				if lo == "" {
					lo = "0"
				}
				if hi == "" {
					hi = "255"
				}
			}
			first, amb1, err1 := parseNumber(lo, 8)
			last, amb2, err2 := parseNumber(hi, 8)
			if err1 != nil || err2 != nil || first > last {
				return nil, ErrNotAddress
			}
			if amb1 || amb2 {
				return nil, ErrAmbiguous
			}
			for n := first; n <= last; n++ {
				p.octets[i][n] = true
			}
		}
	}
	return p, nil
}

type step int

const (
	skip  step = iota // leave this block
	split             // look at the smaller blocks inside it
	stop              // the answer is known
)

// blocks calls visit for each block of addresses in the pattern, from large to
// small. Every block holds at least one address.
func (p *Pattern) blocks(visit func(block Range) step) {
	var walk func(depth int, first [4]byte) bool
	walk = func(depth int, first [4]byte) bool {
		last := first
		for i := depth; i < 4; i++ {
			last[i] = 255
		}
		switch visit(Range{netip.AddrFrom4(first), netip.AddrFrom4(last)}) {
		case stop:
			return false
		case skip:
			return true
		}
		if depth == 4 {
			return true
		}
		for n := range 256 {
			if p.octets[depth][n] {
				first[depth] = byte(n)
				if !walk(depth+1, first) {
					return false
				}
			}
		}
		return true
	}
	walk(0, [4]byte{})
}

// Overlaps implements Addrs. It follows only the two edges of the range, because
// a command can hold thousands of patterns: anything between them is inside.
func (p *Pattern) Overlaps(r Range) bool {
	if !r.First.Is4() || !r.Last.Is4() || r.Last.Less(r.First) {
		return false
	}
	lo, hi := r.First.As4(), r.Last.As4()
	var walk func(depth int, onLo, onHi bool) bool
	walk = func(depth int, onLo, onHi bool) bool {
		if depth == 4 {
			return true
		}
		first, last := 0, 255
		if onLo {
			first = int(lo[depth])
		}
		if onHi {
			last = int(hi[depth])
		}
		for n := first; n <= last; n++ {
			// Every part allows at least one number, so a block that is wholly
			// inside the range holds an address of the pattern.
			if p.octets[depth][n] && walk(depth+1, onLo && n == first, onHi && n == last) {
				return true
			}
		}
		return false
	}
	return walk(0, true, true)
}

// Within implements Addrs.
func (p *Pattern) Within(ranges []Range) bool {
	merged := merge(ranges)
	ok := true
	p.blocks(func(b Range) step {
		overlaps := false
		for _, m := range merged {
			if m.Contains(b.First) && m.Contains(b.Last) {
				return skip
			}
			overlaps = overlaps || m.Overlaps(b)
		}
		if !overlaps {
			ok = false
			return stop
		}
		return split
	})
	return ok
}

// Bounds returns the smallest range that holds everything the text names: an
// address, a range or a pattern, as Addrs.String writes them.
func Bounds(s string) (Range, bool) {
	if r, err := ParseCIDR(s); err == nil {
		return r, true
	}
	if a, err := ParseAddr(s); err == nil {
		return Single(a), true
	}
	if first, last, ok := strings.Cut(s, "-"); ok {
		a, err1 := netip.ParseAddr(first)
		b, err2 := netip.ParseAddr(last)
		if err1 == nil && err2 == nil && a.BitLen() == b.BitLen() && !b.Less(a) {
			return Range{a, b}, true
		}
	}
	p, err := ParsePattern(s)
	if err != nil {
		return Range{}, false
	}
	var first, last [4]byte
	for i := range p.octets {
		first[i] = byte(slices.Index(p.octets[i][:], true))
		for n, set := range p.octets[i] {
			if set {
				last[i] = byte(n)
			}
		}
	}
	return Range{netip.AddrFrom4(first), netip.AddrFrom4(last)}, true
}

// Size counts the addresses in a set. A count too large for the type becomes
// the largest number it holds.
func Size(a Addrs) uint64 {
	switch a := a.(type) {
	case Range:
		first, last := a.First.As16(), a.Last.As16()
		hi := binary.BigEndian.Uint64(last[:8]) - binary.BigEndian.Uint64(first[:8])
		lo, borrow := bits.Sub64(binary.BigEndian.Uint64(last[8:]), binary.BigEndian.Uint64(first[8:]), 0)
		if hi-borrow == 0 && lo < math.MaxUint64 {
			return lo + 1
		}
	case *Pattern:
		n := uint64(1)
		for i := range a.octets {
			set := uint64(0)
			for _, in := range a.octets[i] {
				if in {
					set++
				}
			}
			n *= set
		}
		return n
	}
	return math.MaxUint64
}
