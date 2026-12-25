package scope

import (
	"net/netip"
	"strings"
	"testing"
)

func entry(t *testing.T, s string, change ...func(*Entry)) Entry {
	t.Helper()
	e, err := ParseEntry(s)
	if err != nil {
		t.Fatalf("ParseEntry(%q): %v", s, err)
	}
	for _, c := range change {
		c(&e)
	}
	return e
}

func confirmed(addrs ...string) func(*Entry) {
	return func(e *Entry) {
		for _, a := range addrs {
			e.Confirmed = append(e.Confirmed, netip.MustParseAddr(a))
		}
	}
}

func lookup(addrs ...string) Lookup {
	var l Lookup
	for _, a := range addrs {
		l.Addrs = append(l.Addrs, netip.MustParseAddr(a))
	}
	return l
}

func addr(t *testing.T, s string) Target {
	t.Helper()
	if strings.Contains(s, "/") {
		return Target{Addrs: rng(t, s)}
	}
	if p, err := ParsePattern(s); err == nil && strings.ContainsAny(s, "-*,") {
		return Target{Addrs: p}
	}
	return Target{Addrs: Single(netip.MustParseAddr(s))}
}

func web(host string, port uint16) Target {
	return Target{Host: host, Web: true, Ports: []uint16{port}}
}

func check(t *testing.T, c Context, target Target, want Verdict, reason string) Decision {
	t.Helper()
	d := c.Check(target)
	if d.Verdict != want {
		t.Errorf("%s = %v (%s), want %v", target, d.Verdict, d.Reason, want)
	}
	if !strings.Contains(d.Reason, reason) {
		t.Errorf("%s: reason %q does not mention %q", target, d.Reason, reason)
	}
	return d
}

func TestParseEntry(t *testing.T) {
	tests := []struct {
		in, value string
		typ       EntryType
		rule      Rule
	}{
		{"10.0.0.0/24", "10.0.0.0/24", TypeCIDR, Include},
		{"10.0.0.9/24", "10.0.0.0/24", TypeCIDR, Include},
		{"!10.0.0.10", "10.0.0.10", TypeIP, Exclude},
		{" ! 10.10 ", "10.0.0.10", TypeIP, Exclude},
		{"2001:db8::1", "2001:db8::1", TypeIP, Include},
		{"App.Acme.Test.", "app.acme.test", TypeDomain, Include},
		{"*.acme.test", "*.acme.test", TypeWildcard, Include},
		{"https://App.acme.test/Payments/", "https://app.acme.test/Payments/", TypeApp, Include},
		{"!http://10.0.0.5:8080/admin", "http://10.0.0.5:8080/admin", TypeApp, Exclude},
	}
	for _, tt := range tests {
		e := entry(t, tt.in)
		if e.Type != tt.typ || e.Rule != tt.rule || e.Value != tt.value {
			t.Errorf("ParseEntry(%q) = %v %v %q", tt.in, e.Type, e.Rule, e.Value)
		}
	}
	for _, in := range []string{"", "!", "10.0.0.300", "012.0.0.10", "10.0.0.0/33", "a b", "*.*.test", "a.*.test",
		"*", "*.", "аcme.test", "-a.test", "http://", "http://user@acme.test/", "ftp://acme.test/", "a..b", "1.2.3.4.5"} {
		if e, err := ParseEntry(in); err == nil {
			t.Errorf("ParseEntry(%q) = %+v, want an error", in, e)
		}
	}
}

func TestAddresses(t *testing.T) {
	c := Context{Entries: []Entry{entry(t, "10.0.0.0/24"), entry(t, "!10.0.0.10"), entry(t, "2001:db8::/64"), entry(t, "!2001:db8::bad")}}
	check(t, c, addr(t, "10.0.0.5"), InScope, "")
	check(t, c, addr(t, "10.0.0.10"), Refused, "10.0.0.10")
	check(t, c, addr(t, "10.0.0.0/24"), Refused, "10.0.0.10")
	check(t, c, addr(t, "10.0.0.1-9"), InScope, "")
	check(t, c, addr(t, "10.0.0-3.5"), NotApproved, "")
	check(t, c, addr(t, "10.0.0-3.10"), Refused, "")
	check(t, c, addr(t, "0.0.0.0/0"), Refused, "")
	check(t, c, addr(t, "2001:db8::5"), InScope, "")
	check(t, c, addr(t, "2001:db8::bad"), Refused, "")
	check(t, c, addr(t, "2001:db8::/64"), Refused, "")
	check(t, c, addr(t, "fe80::1"), NotApproved, "")
	check(t, Context{}, addr(t, "10.0.0.5"), NotApproved, "")
	check(t, c, Target{}, NotApproved, "")
}

func TestExclusionBeatsMoreSpecificInclusion(t *testing.T) {
	c := Context{Entries: []Entry{entry(t, "10.0.0.10"), entry(t, "!10.0.0.0/24")}}
	check(t, c, addr(t, "10.0.0.10"), Refused, "")
}

func TestToolCanLeaveOutTheExclusion(t *testing.T) {
	c := Context{Entries: []Entry{entry(t, "10.0.0.0/24"), entry(t, "!10.0.0.8/29")}}
	target := addr(t, "10.0.0.0/24")
	target.Except = []Range{rng(t, "10.0.0.8/29")}
	check(t, c, target, InScope, "")
	target.Except = []Range{rng(t, "10.0.0.10/32")}
	check(t, c, target, Refused, "")
}

func TestEndsOfARange(t *testing.T) {
	c := Context{Entries: []Entry{entry(t, "10.0.0.0/24"), entry(t, "10.0.9.0/31")}}
	check(t, c, addr(t, "10.0.0.0"), NotApproved, "end of")
	check(t, c, addr(t, "10.0.0.255"), NotApproved, "end of")
	check(t, c, addr(t, "10.0.9.0"), InScope, "")
	d := check(t, c, addr(t, "10.0.0.0/24"), InScope, "")
	if len(d.NotTested) != 2 {
		t.Errorf("NotTested = %v, want both ends", d.NotTested)
	}
	if d := check(t, c, addr(t, "10.0.0.1-9"), InScope, ""); len(d.NotTested) != 0 {
		t.Errorf("NotTested = %v, want none", d.NotTested)
	}
	c.Entries = append(c.Entries, entry(t, "10.0.0.255"))
	check(t, c, addr(t, "10.0.0.255"), InScope, "")
}

func TestToolsHost(t *testing.T) {
	c := Context{Entries: []Entry{entry(t, "10.0.0.0/24")}, ToolsHost: []netip.Addr{netip.MustParseAddr("10.0.0.7")}}
	check(t, c, addr(t, "10.0.0.7"), NotApproved, "tools host")
	if d := check(t, c, addr(t, "10.0.0.1-9"), InScope, ""); len(d.NotTested) != 1 {
		t.Errorf("NotTested = %v, want the tools host", d.NotTested)
	}
	c.Entries = append(c.Entries, entry(t, "10.0.0.7"))
	check(t, c, addr(t, "10.0.0.7"), InScope, "")
}

func TestNames(t *testing.T) {
	c := Context{
		Entries: []Entry{
			entry(t, "example.test", confirmed("203.0.113.1")),
			entry(t, "*.example.test"),
			entry(t, "!secret.example.test"),
			entry(t, "!*.internal.example.test"),
		},
		Lookups: map[string]Lookup{
			"example.test":        lookup("203.0.113.1"),
			"www.example.test":    lookup("203.0.113.2"),
			"secret.example.test": lookup("203.0.113.66"),
		},
	}
	check(t, c, web("example.test", 443), InScope, "")
	check(t, c, web("EXAMPLE.test.", 443), InScope, "")
	check(t, c, web("www.example.test", 443), Pending, "203.0.113.2")
	check(t, c, web("new.example.test", 443), Pending, "looked up")
	check(t, c, web("secret.example.test", 443), Refused, "")
	check(t, c, web("a.b.internal.example.test", 443), Refused, "")
	check(t, c, web("notexample.test", 443), NotApproved, "")
	check(t, c, web("example.test.evil.test", 443), NotApproved, "")

	only := Context{Entries: []Entry{entry(t, "*.example.test")}}
	check(t, only, web("example.test", 443), NotApproved, "")
	only = Context{Entries: []Entry{entry(t, "example.test")}}
	check(t, only, web("www.example.test", 443), NotApproved, "")
}

func TestNameNeverWidensScope(t *testing.T) {
	name := func(addrs ...string) Context {
		return Context{
			Entries:   []Entry{entry(t, "app.acme.test", confirmed("203.0.113.1", "10.0.0.5", "169.254.169.254"))},
			Lookups:   map[string]Lookup{"app.acme.test": lookup(addrs...)},
			ToolsHost: []netip.Addr{netip.MustParseAddr("203.0.113.99")},
		}
	}
	target := web("app.acme.test", 443)
	check(t, name("203.0.113.1"), target, InScope, "")
	check(t, name("203.0.113.1", "203.0.113.50"), target, Pending, "203.0.113.50")
	for _, a := range []string{"10.0.0.5", "127.0.0.1", "169.254.169.254", "::1", "fe80::1", "fd00:ec2::254", "0.0.0.0",
		"100.100.100.200", "224.0.0.1", "203.0.113.99", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"} {
		check(t, name("203.0.113.1", a), target, NotApproved, "")
	}

	lab := name("10.0.0.5")
	lab.Entries = append(lab.Entries, entry(t, "10.0.0.0/24"))
	check(t, lab, target, InScope, "")
	lab.Entries = append(lab.Entries, entry(t, "!10.0.0.5"))
	check(t, lab, target, Refused, "10.0.0.5")
}

func TestAlias(t *testing.T) {
	c := Context{
		Entries: []Entry{entry(t, "shop.acme.test"), entry(t, "*.acme.test")},
		Lookups: map[string]Lookup{"shop.acme.test": {Alias: "acme.hosting.test", Addrs: lookup("203.0.113.1").Addrs}},
	}
	check(t, c, web("shop.acme.test", 443), Pending, "acme.hosting.test")
	c.Entries[0].Confirmed = lookup("203.0.113.1").Addrs
	check(t, c, web("shop.acme.test", 443), InScope, "")
	c.Entries = append(c.Entries, entry(t, "!acme.hosting.test"))
	check(t, c, web("shop.acme.test", 443), Refused, "")
}

func TestWebsiteOrWholeServer(t *testing.T) {
	c := Context{
		Entries: []Entry{entry(t, "app.acme.test", confirmed("203.0.113.1"))},
		Lookups: map[string]Lookup{"app.acme.test": lookup("203.0.113.1")},
	}
	scan := Target{Host: "app.acme.test"}
	check(t, c, scan, Refused, "only the website")
	check(t, c, web("app.acme.test", 8080), Refused, "8080")
	check(t, c, web("app.acme.test", 80), InScope, "")
	check(t, c, Target{Host: "app.acme.test", Web: true}, Refused, "")

	c.Entries[0].WebPorts = []uint16{8080}
	check(t, c, web("app.acme.test", 8080), InScope, "")
	check(t, c, web("app.acme.test", 80), Refused, "")

	c.Entries[0].Covers = WholeServer
	check(t, c, scan, InScope, "")
	c.Lookups["app.acme.test"] = lookup("203.0.113.2")
	check(t, c, scan, Pending, "")
	// An address linked to a name is not in scope by itself.
	c.Lookups["app.acme.test"] = lookup("203.0.113.1")
	check(t, c, addr(t, "203.0.113.1"), Pending, "app.acme.test")
}

func TestExcludedName(t *testing.T) {
	c := Context{
		Entries: []Entry{
			entry(t, "10.0.0.0/24"), entry(t, "!payroll.acme.test"), entry(t, "!*.old.acme.test"),
			entry(t, "www.acme.test", confirmed("203.0.113.7")), entry(t, "!private.acme.test"),
		},
		Lookups: map[string]Lookup{
			"payroll.acme.test": lookup("10.0.0.77"),
			"a.old.acme.test":   lookup("10.0.0.78"),
			"www.acme.test":     lookup("203.0.113.7"),
			"private.acme.test": lookup("203.0.113.7"),
		},
	}
	check(t, c, addr(t, "10.0.0.77"), Refused, "payroll.acme.test")
	check(t, c, addr(t, "10.0.0.78"), Refused, "a.old.acme.test")
	check(t, c, addr(t, "10.0.0.70-80"), Refused, "")
	check(t, c, addr(t, "10.0.0.5"), InScope, "")
	// The excluded name shares its address with an allowed website.
	check(t, c, web("www.acme.test", 443), Refused, "private.acme.test")

	// Last known addresses still block, and Rogue says they are old.
	c.Lookups["payroll.acme.test"] = Lookup{Addrs: lookup("10.0.0.77").Addrs, Stale: true}
	check(t, c, addr(t, "10.0.0.77"), Refused, "last known")
	if d := check(t, c, addr(t, "10.0.0.5"), InScope, ""); len(d.Warnings) == 0 {
		t.Error("want a warning about an old lookup")
	}
	// With no address known at all, Rogue has to ask.
	delete(c.Lookups, "payroll.acme.test")
	check(t, c, addr(t, "10.0.0.5"), Pending, "payroll.acme.test")
	check(t, c, addr(t, "10.0.0.10"), Pending, "payroll.acme.test")
}

func TestExcludedPage(t *testing.T) {
	c := Context{
		Entries: []Entry{entry(t, "app.acme.test", confirmed("203.0.113.1")), entry(t, "!https://app.acme.test/payments")},
		Lookups: map[string]Lookup{"app.acme.test": lookup("203.0.113.1")},
	}
	page := func(p string) Target {
		target := web("app.acme.test", 443)
		target.Path, target.AvoidsPages = p, true
		return target
	}
	check(t, c, page("/"), InScope, "")
	check(t, c, page("/paymentsinfo"), InScope, "")
	for _, p := range []string{"/payments", "/payments/", "/payments/x", "/Payments", "//payments", "/a/../payments",
		"/%70ayments", "/%2570ayments", "/payments?x=1", "/payments;v=1", "/./payments", `/a\..\payments`, "/payments%2fx", "/a/%2e%2e/payments", "/%zz"} {
		check(t, c, page(p), Refused, "")
	}
	raw := web("app.acme.test", 443)
	raw.Path = "/"
	check(t, c, raw, Refused, "cannot be sure")
	check(t, c, web("app.acme.test", 80), Refused, "cannot be sure")
	byAddress := addr(t, "203.0.113.1")
	byAddress.Web = true
	c.Entries = append(c.Entries, entry(t, "203.0.113.0/24"))
	check(t, c, byAddress, Refused, "cannot be sure")
	check(t, c, addr(t, "203.0.113.1"), InScope, "")

	// Excluding a site without a page excludes the whole name.
	c.Entries = []Entry{entry(t, "app.acme.test", confirmed("203.0.113.1")), entry(t, "!https://app.acme.test/")}
	check(t, c, page("/"), Refused, "")
	c.Entries = []Entry{entry(t, "10.0.0.0/24"), entry(t, "!http://10.0.0.10")}
	check(t, c, addr(t, "10.0.0.10"), Refused, "")
}

func TestIncludedApp(t *testing.T) {
	c := Context{
		Entries: []Entry{entry(t, "https://app.acme.test/shop", confirmed("203.0.113.1")), entry(t, "http://10.0.0.5:8080")},
		Lookups: map[string]Lookup{"app.acme.test": lookup("203.0.113.1")},
	}
	shop := web("app.acme.test", 443)
	shop.Path = "/shop/cart"
	check(t, c, shop, InScope, "")
	shop.Path = "/shop/../admin"
	check(t, c, shop, NotApproved, "")
	check(t, c, web("app.acme.test", 443), NotApproved, "")
	check(t, c, Target{Host: "app.acme.test"}, Refused, "")
	api := addr(t, "10.0.0.5")
	check(t, c, api, NotApproved, "")
	api.Web, api.Ports = true, []uint16{8080}
	check(t, c, api, InScope, "")
	api.Ports = []uint16{80}
	check(t, c, api, NotApproved, "")
}

func TestSiteNameOnly(t *testing.T) {
	// A Host header names a site without opening a connection to it.
	c := Context{Entries: []Entry{entry(t, "app.acme.test"), entry(t, "!hr.acme.test"), entry(t, "10.0.0.0/24")}}
	name := func(h string) Target { return Target{Host: h, NameOnly: true, Web: true, Ports: []uint16{80}} }
	check(t, c, name("app.acme.test"), InScope, "")
	check(t, c, name("hr.acme.test"), Refused, "")
	check(t, c, name("other.test"), NotApproved, "")
}

func TestExcludedPageReachedAnotherWay(t *testing.T) {
	c := Context{
		Entries: []Entry{entry(t, "10.0.0.0/24"), entry(t, "!http://10.0.0.5/admin"), entry(t, "!http://app.lab.test/pay"), entry(t, "www.lab.test")},
		Lookups: map[string]Lookup{"app.lab.test": lookup("10.0.0.9"), "www.lab.test": lookup("10.0.0.5")},
	}
	for _, s := range []string{"10.0.0.4-6", "10.0.0.8-9", "10.0.0.0/24"} {
		target := addr(t, s)
		check(t, c, target, InScope, "")
		target.Web = true
		check(t, c, target, Refused, "cannot be sure")
	}
	check(t, c, web("www.lab.test", 80), Refused, "cannot be sure")
}
