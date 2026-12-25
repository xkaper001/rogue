package scope

import (
	"net/netip"
	"slices"
	"testing"
)

// passes says whether the gateway would let a connection through.
func passes(g Gateway, a string, port uint16) bool {
	addr := netip.MustParseAddr(a)
	if slices.ContainsFunc(g.Block, func(r Range) bool { return r.Contains(addr) }) {
		return false
	}
	return slices.ContainsFunc(g.Allow, func(w Way) bool {
		return w.Contains(addr) && (len(w.Ports) == 0 || slices.Contains(w.Ports, port))
	})
}

func TestGatewayFollowsTheScope(t *testing.T) {
	entries := func(lines ...string) (out []Entry) {
		for _, s := range lines {
			e, err := ParseEntry(s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, e)
		}
		return out
	}
	addrs := func(all ...string) (out []netip.Addr) {
		for _, a := range all {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	c := Context{
		Entries: entries("10.0.0.0/24", "!10.0.0.10", "!10.0.0.64/28", "fd00:a::/64", "10.0.0.255",
			"shop.test", "server.test", "*.wild.test", "http://192.0.2.7:8080/", "https://app.test/admin", "!old.test", "!*.gone.test"),
		Lookups: map[string]Lookup{
			"old.test":    {Addrs: addrs("10.0.0.20", "203.0.113.9"), Stale: true},
			"a.gone.test": {Addrs: addrs("10.0.0.21")},
			"shop.test":   {Addrs: addrs("203.0.113.5", "203.0.113.6")}, // the second is not confirmed
		},
		ToolsHost: addrs("10.0.0.30", "10.0.0.31"),
	}
	for i := range c.Entries {
		e := &c.Entries[i]
		switch e.Value {
		case "shop.test":
			e.Confirmed = addrs("203.0.113.5", "203.0.113.9", "169.254.169.254", "192.168.1.1", "10.0.0.30")
		case "server.test":
			e.Confirmed, e.Covers = addrs("203.0.113.20"), WholeServer
		case "*.wild.test":
			e.Confirmed, e.WebPorts = addrs("203.0.113.30"), []uint16{8443}
		}
		if e.host == "app.test" {
			e.Confirmed = addrs("203.0.113.40")
		}
	}
	c.Entries = append(c.Entries, entries("10.0.0.31")...)
	g := c.Gateway()
	for _, tt := range []struct {
		addr string
		port uint16
		want bool
		why  string
	}{
		{"10.0.0.5", 22, true, "in the range"},
		{"10.0.0.10", 80, false, "excluded address"},
		{"10.0.0.70", 80, false, "excluded range"},
		{"10.0.0.20", 80, false, "last known address of an excluded name"},
		{"10.0.0.21", 80, false, "seen under an excluded wildcard"},
		{"10.0.0.0", 80, false, "first address"},
		{"10.0.0.255", 80, true, "last address, added on its own"},
		{"10.0.0.30", 80, false, "the tools host"},
		{"10.0.0.31", 80, true, "the tools host's address, added on its own"},
		{"10.0.1.5", 80, false, "outside"},
		{"fd00:a::5", 80, true, "IPv6 in the range"},
		{"fd00:a::", 80, false, "first IPv6 address"},
		{"fd00:b::5", 80, false, "IPv6 outside"},
		{"203.0.113.5", 443, true, "confirmed website"},
		{"203.0.113.5", 22, false, "only the website"},
		{"203.0.113.6", 443, false, "not confirmed"},
		{"203.0.113.9", 443, false, "confirmed, but an excluded name is there too"},
		{"169.254.169.254", 80, false, "a name never allows cloud metadata"},
		{"192.168.1.1", 80, false, "a name never allows a private address"},
		{"203.0.113.20", 22, true, "whole server"},
		{"203.0.113.30", 8443, true, "listed port of a wildcard"},
		{"203.0.113.30", 443, false, "port that is not listed"},
		{"192.0.2.7", 8080, true, "website at an address"},
		{"192.0.2.7", 80, false, "another port there"},
		{"203.0.113.40", 443, true, "a page's website"},
	} {
		if got := passes(g, tt.addr, tt.port); got != tt.want {
			t.Errorf("%s port %d (%s): passes %v", tt.addr, tt.port, tt.why, got)
		}
	}
	if !slices.Equal(g.Alone, addrs("10.0.0.255", "10.0.0.31")) {
		t.Errorf("added on their own: %v", g.Alone)
	}
	if g := (Context{}).Gateway(); len(g.Allow) != 0 {
		t.Errorf("an empty scope allows %v", g.Allow)
	}
}

func TestGatewayNames(t *testing.T) {
	var c Context
	for _, s := range []string{"10.0.0.0/24", "shop.test", "*.acme.test", "https://app.test/admin", "!old.acme.test", "!*.dev.acme.test", "!https://shop.test/private"} {
		e, err := ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		c.Entries = append(c.Entries, e)
	}
	g := c.Gateway()
	for name, want := range map[string]bool{
		"shop.test": true, "SHOP.test.": true, "app.test": true, "a.acme.test": true, "a.b.acme.test": true,
		"acme.test": false, "old.acme.test": false, "x.dev.acme.test": false, "dev.acme.test": true,
		"other.test": false, "notshop.test": false, "xacme.test": false, "shop.test.evil.test": false,
		"": false, ".": false, "test": false, "a b.acme.test": false, "10.0.0.5": false,
	} {
		if got := g.AllowsName(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
		if got := (Gateway{}).AllowsName(name); got {
			t.Errorf("%q: allowed by an empty scope", name)
		}
	}
}
