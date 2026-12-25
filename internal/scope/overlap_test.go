package scope

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
)

// slowOverlaps looks at every block of the pattern.
func slowOverlaps(p *Pattern, r Range) (found bool) {
	p.blocks(func(b Range) step {
		switch {
		case !b.Overlaps(r):
			return skip
		case r.Contains(b.First) && r.Contains(b.Last):
			found = true
			return stop
		}
		return split
	})
	return found
}

func TestOverlapsAcrossOctets(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	number := func() int { return []int{0, 1, 5, 9, 10, 127, 254, 255}[rnd.IntN(8)] }
	addr := func() netip.Addr {
		return netip.AddrFrom4([4]byte{byte(number()), byte(number()), byte(number()), byte(number())})
	}
	part := func() string {
		a, b := number(), number()
		switch rnd.IntN(4) {
		case 0:
			return "*"
		case 1:
			return fmt.Sprintf("%d-%d", min(a, b), max(a, b))
		case 2:
			return fmt.Sprintf("%d,%d", a, b)
		}
		return fmt.Sprint(a)
	}
	hits := 0
	for range 20000 {
		p, err := ParsePattern(part() + "." + part() + "." + part() + "." + part())
		if err != nil {
			t.Fatal(err)
		}
		r := Range{addr(), addr()}
		if r.Last.Less(r.First) {
			r.First, r.Last = r.Last, r.First
		}
		if rnd.IntN(3) == 0 {
			r.Last = r.First
		}
		want := slowOverlaps(p, r)
		if want {
			hits++
		}
		if got := p.Overlaps(r); got != want {
			t.Fatalf("%s and %s: %v, want %v", p, r, got, want)
		}
	}
	if hits < 2000 || hits > 18000 {
		t.Errorf("%d of 20000 overlap, so this test compares too little", hits)
	}
	p, _ := ParsePattern("*.*.*.*")
	if p.Overlaps(Single(netip.MustParseAddr("2001:db8::1"))) {
		t.Error("an IPv4 pattern holds no IPv6 address")
	}
}
