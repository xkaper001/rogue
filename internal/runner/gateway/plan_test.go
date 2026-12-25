package gateway

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"testing"
)

func TestCablesNeverShareAddresses(t *testing.T) {
	s, err := newSite(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[netip.Addr]int{}
	for n := 1; n < maxActions; n++ {
		c, err := s.actionCable(n)
		if err != nil {
			t.Fatal(err)
		}
		if c.near4.Masked() != c.far4.Masked() || c.near6.Masked() != c.far6.Masked() {
			t.Fatalf("the ends of cable %d cannot reach each other: %+v", n, c)
		}
		for _, p := range []netip.Prefix{c.near4, c.far4, c.near6, c.far6} {
			if old, ok := seen[p.Addr()]; ok {
				t.Fatalf("%s is on cables %d and %d", p, old, n)
			}
			seen[p.Addr()] = n
		}
		if !actionSide.Contains(c.near4.Addr()) || !actionSide.Contains(c.far4.Addr()) || !c.near6.Addr().IsPrivate() {
			t.Fatalf("cable %d is outside its range: %+v", n, c)
		}
	}
	for _, n := range []int{-1, 0, maxActions, 1 << 20} {
		if c, err := s.actionCable(n); err == nil {
			t.Errorf("cable %d: %+v", n, c)
		}
	}
}

func TestUplinkAvoidsWhatIsInUse(t *testing.T) {
	first := cable{}
	first.near4, _ = cable4(hostSide, 0)
	random := func() *bytes.Reader { return bytes.NewReader([]byte{0, 0, 0, 1, 0, 2}) }
	s := site{0xfd, 1}
	c, err := uplink(random(), s, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	if err != nil || c.near4 != first.near4 {
		t.Errorf("a default route takes nothing: %+v, %v", c, err)
	}
	c, err = uplink(random(), s, []netip.Prefix{first.near4.Masked()})
	if err != nil || c.near4.Masked() == first.near4.Masked() {
		t.Errorf("used a range that is taken: %+v, %v", c, err)
	}
	if c, err := uplink(rand.Reader, s, []netip.Prefix{netip.MustParsePrefix("198.0.0.0/8")}); err == nil {
		t.Errorf("found %+v in a full range", c)
	}
}
