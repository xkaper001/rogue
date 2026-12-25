package scope

import (
	"net/netip"
	"testing"
)

// FuzzParseEntry checks that a tidied entry reads back as the same entry.
func FuzzParseEntry(f *testing.F) {
	for _, s := range []string{"10.0.0.0/24", "!10.10", "*.a.test", "a.test", "https://a.test:8443/x%20y/../z", "::ffff:10.0.0.0/120", "!http://[2001:db8::1]/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, err := ParseEntry(s)
		if err != nil {
			return
		}
		again, err := ParseEntry(e.Value)
		if err != nil || again.Value != e.Value || again.Type != e.Type || again.addrs != e.addrs || again.host != e.host || again.page != e.page {
			t.Errorf("ParseEntry(%q) = %+v, read back as %+v, %v", s, e, again, err)
		}
	})
}

// FuzzPattern compares patterns with a plain look at every address in a /24.
func FuzzPattern(f *testing.F) {
	f.Add("10.0.0.1-20", byte(1), byte(20))
	f.Add("10.0.0.*", byte(10), byte(10))
	f.Add("10.0.0.5,7,9-", byte(6), byte(8))
	f.Fuzz(func(t *testing.T, s string, a, b byte) {
		p, err := ParsePattern(s)
		if err != nil {
			return
		}
		if a > b {
			a, b = b, a
		}
		at := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, n}) }
		r := Range{at(a), at(b)}
		overlaps, within := false, true
		for i := range p.octets[3] {
			if !p.octets[3][i] {
				continue
			}
			if byte(i) >= a && byte(i) <= b {
				overlaps = true
			} else {
				within = false
			}
		}
		for i, want := range []int{10, 0, 0} {
			overlaps = overlaps && p.octets[i][want]
			for n, on := range p.octets[i] {
				within = within && (!on || n == want)
			}
		}
		if p.Overlaps(r) != overlaps || p.Within([]Range{r}) != within {
			t.Errorf("%q against %s: overlaps %v want %v, within %v want %v", s, r, p.Overlaps(r), overlaps, p.Within([]Range{r}), within)
		}
	})
}
