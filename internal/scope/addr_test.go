package scope

import (
	"errors"
	"math"
	"net/netip"
	"testing"
)

func TestParseAddrSpellings(t *testing.T) {
	tests := []struct {
		in, want string
		err      error
	}{
		{"10.0.0.10", "10.0.0.10", nil},
		{"10.10", "10.0.0.10", nil},
		{"10.0.10", "10.0.0.10", nil},
		{"167772170", "10.0.0.10", nil},
		{"0x0a00000a", "10.0.0.10", nil},
		{"0XA.0.0.0xa", "10.0.0.10", nil},
		{"0", "0.0.0.0", nil},
		{"::ffff:10.0.0.10", "10.0.0.10", nil},
		{"fe80::1%en0", "fe80::1", nil},
		{"2001:DB8::1", "2001:db8::1", nil},
		{"012.0.0.10", "", ErrAmbiguous},
		{"10.0.0.010", "", ErrAmbiguous},
		{"00.0.0.10", "", ErrAmbiguous},
		{"::ffff:0a00:000a", "10.0.0.10", nil},
		{"10.0.0.256", "", ErrNotAddress},
		{"10.0.0.0.1", "", ErrNotAddress},
		{"4294967296", "", ErrNotAddress},
		{"99999999999999999999999", "", ErrNotAddress},
		{"0x", "", ErrNotAddress},
		{"10..1", "", ErrNotAddress},
		{"dc01", "", ErrNotAddress},
		{"", "", ErrNotAddress},
		{"１0.0.0.10", "", ErrNotAddress},
	}
	for _, tt := range tests {
		got, err := ParseAddr(tt.in)
		if !errors.Is(err, tt.err) {
			t.Errorf("ParseAddr(%q) error = %v, want %v", tt.in, err, tt.err)
			continue
		}
		if err == nil && got.String() != tt.want {
			t.Errorf("ParseAddr(%q) = %v, want %s", tt.in, got, tt.want)
		}
	}
}

func TestParseCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/24":         "10.0.0.0-10.0.0.255",
		"10.0.0.77/24":        "10.0.0.0-10.0.0.255",
		"10.10/31":            "10.0.0.10-10.0.0.11",
		"0.0.0.0/0":           "0.0.0.0-255.255.255.255",
		"2001:db8::/126":      "2001:db8::-2001:db8::3",
		"::ffff:10.0.0.0/120": "10.0.0.0-10.0.0.255",
	} {
		got, err := ParseCIDR(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseCIDR(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1", "10.0.0.0/024", "a/24", "10.0.0.0", "::ffff:10.0.0.0/64"} {
		if got, err := ParseCIDR(in); err == nil {
			t.Errorf("ParseCIDR(%q) = %v, want an error", in, got)
		}
	}
}

func rng(t *testing.T, s string) Range {
	t.Helper()
	r, err := ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPattern(t *testing.T) {
	scope := []Range{rng(t, "10.0.0.0/24")}
	bad := rng(t, "10.0.0.10/32")
	tests := []struct {
		in               string
		within, excluded bool
	}{
		{"10.0.0.1-20", true, true},
		{"10.0.0.1-9", true, false},
		{"10.0.0.11-", true, false},
		{"10.0.0.-9", true, false},
		{"10.0.0-3.5", false, false},
		{"10.0.0-3.10", false, true},
		{"10.0.0.*", true, true},
		{"10.0.0.1,3,9-11", true, true},
		{"*.*.*.5", false, false},
		{"*.*.*.*", false, true},
	}
	for _, tt := range tests {
		p, err := ParsePattern(tt.in)
		if err != nil {
			t.Errorf("ParsePattern(%q): %v", tt.in, err)
			continue
		}
		if got := p.Within(scope); got != tt.within {
			t.Errorf("%q within scope = %v, want %v", tt.in, got, tt.within)
		}
		if got := p.Overlaps(bad); got != tt.excluded {
			t.Errorf("%q overlaps the exclusion = %v, want %v", tt.in, got, tt.excluded)
		}
	}
	for _, in := range []string{"10.0.0", "10.0.0.20-1", "10.0.0.256", "10.0.0.1,", "10.0.0.x", "10.0.0.1-2-3", ""} {
		if _, err := ParsePattern(in); err == nil {
			t.Errorf("ParsePattern(%q) succeeded, want an error", in)
		}
	}
	if _, err := ParsePattern("10.0.0.01-9"); !errors.Is(err, ErrAmbiguous) {
		t.Errorf("leading zero in a pattern: %v, want ErrAmbiguous", err)
	}
}

func TestWithinJoinsNeighbouringRanges(t *testing.T) {
	halves := []Range{rng(t, "10.0.0.128/25"), rng(t, "10.0.0.0/25")}
	whole := rng(t, "10.0.0.0/24")
	if !whole.Within(halves) {
		t.Error("two halves should cover the whole range")
	}
	p, err := ParsePattern("10.0.0.100-200")
	if err != nil || !p.Within(halves) {
		t.Errorf("a pattern across both halves should be covered (%v)", err)
	}
	if whole.Within(halves[:1]) {
		t.Error("one half should not cover the whole range")
	}
	if whole.Within(nil) {
		t.Error("nothing covers nothing")
	}
	all := Range{netip.IPv4Unspecified(), netip.MustParseAddr("255.255.255.255")}
	if !all.Within([]Range{all}) || all.Within([]Range{{netip.IPv6Unspecified(), netip.MustParseAddr("ffff::")}}) {
		t.Error("the last address and mixed families are handled wrongly")
	}
}

func TestBounds(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5": "10.0.0.5 10.0.0.5", "10.0.0.0/30": "10.0.0.0 10.0.0.3", "10.0.0.1-9": "10.0.0.1 10.0.0.9",
		"10.0,2.*.5": "10.0.0.5 10.2.255.5", "2001:db8::1-2001:db8::9": "2001:db8::1 2001:db8::9", "10.0.0.1-10.0.0.9": "10.0.0.1 10.0.0.9",
		"app.test": "", "": "", "a-b": "",
	} {
		r, ok := Bounds(in)
		got := ""
		if ok {
			got = r.First.String() + " " + r.Last.String()
		}
		if got != want {
			t.Errorf("Bounds(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSize(t *testing.T) {
	for in, want := range map[string]uint64{"10.0.0.0/24": 256, "10.0.0.0/8": 1 << 24, "0.0.0.0/0": 1 << 32, "2001:db8::/64": math.MaxUint64, "2001:db8::/120": 256} {
		r, err := ParseCIDR(in)
		if err != nil || Size(r) != want {
			t.Errorf("Size(%s) = %d, %v", in, Size(r), err)
		}
	}
	p, _ := ParsePattern("10.0,2.*.1-9")
	if Size(p) != 2*256*9 {
		t.Errorf("pattern: %d", Size(p))
	}
}
