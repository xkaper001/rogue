package action

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

func testScope(t *testing.T, entries ...string) scope.Context {
	t.Helper()
	c := scope.Context{Lookups: map[string]scope.Lookup{
		"app.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}},
		"srv.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")}},
	}}
	if entries == nil {
		entries = []string{"10.0.0.0/8", "!10.0.0.10", "2001:db8::/64", "app.acme.test", "srv.acme.test"}
	}
	for _, s := range entries {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(s, "acme.test") {
			e.Confirmed = c.Lookups[s].Addrs
		}
		if s == "srv.acme.test" {
			e.Covers = scope.WholeServer
		}
		c.Entries = append(c.Entries, e)
	}
	return c
}

func testSetup(t *testing.T, entries ...string) Setup {
	return Setup{Scope: testScope(t, entries...), OS: "linux", RawSockets: true, Templates: "/opt/templates",
		ReadFile: func(string) ([]byte, error) { return []byte("admin\nlogin\n"), nil }}
}

func fieldsFor(k Kind, target string) map[string]string {
	return map[string]string{Fields(k)[0].Name: target}
}

func TestEveryBuiltInActionBuilds(t *testing.T) {
	for _, k := range Kinds() {
		target := "10.0.0.5"
		if k == DNSLookup {
			target = "app.acme.test"
		} else if kindGroups[k] == web || k == KnownIssues {
			target = "http://10.0.0.5/"
		}
		p, err := Build(k, fieldsFor(k, target), testSetup(t))
		if err != nil {
			t.Errorf("%s: %v", k, err)
			continue
		}
		if len(p.Argv) == 0 || len(p.Targets) == 0 || p.TimeLimit == 0 || p.Rate <= 0 || p.Rate > maxRate || k.Title() == "" || k.Tool() != p.Argv[0] {
			t.Errorf("%s: %+v", k, p)
		}
		if p.Estimate > p.TimeLimit {
			t.Errorf("%s: takes %v, longer than %v", k, p.Estimate, p.TimeLimit)
		}
		for _, f := range Fields(k) {
			if p.Fields[f.Name] == "" {
				t.Errorf("%s: %s has no value", k, f.Name)
			}
		}
		for _, tg := range p.Targets {
			if d := testScope(t).Check(tg); d.Verdict != scope.InScope {
				t.Errorf("%s: %s is %s: %s", k, tg, d.Verdict, d.Reason)
			}
		}
	}
}

// The scanner reads the command without knowing how it was built. Both must
// agree on where it goes.
func TestScannerAgreesWithBuiltCommands(t *testing.T) {
	setup := testSetup(t)
	for _, c := range []struct {
		kind   Kind
		target string
		want   scope.Verdict
	}{
		{FindHosts, "10.1.0.0/24", scope.InScope}, {FindHosts, "10.0.0.0/24", scope.Refused},
		{ServiceScan, "10.0.0.5", scope.InScope}, {ServiceScan, "10.0.0.10", scope.Refused}, {ServiceScan, "10.0.0.1-9", scope.InScope},
		{ServiceScan, "2001:db8::5", scope.InScope}, {ServiceScan, "192.0.2.1", scope.NotApproved}, {ServiceScan, "167772165", scope.InScope},
		{FullPortScan, "10.0.0.5", scope.InScope}, {UDPScan, "10.0.0.5", scope.InScope},
		{PageCheck, "http://10.0.0.5/a?b=c'd", scope.InScope}, {PageCheck, "https://10.0.0.10/", scope.Refused}, {PageCheck, "http://[2001:db8::5]:8080/", scope.InScope},
		{ContentDiscovery, "http://10.0.0.5/", scope.InScope}, {ContentDiscovery, "http://192.0.2.1/", scope.NotApproved},
		{WebFingerprint, "http://10.0.0.5/", scope.InScope},
	} {
		p, err := Build(c.kind, fieldsFor(c.kind, c.target), setup)
		if err != nil {
			t.Errorf("%s %s: %v", c.kind, c.target, err)
			continue
		}
		worst := scope.InScope
		for _, tg := range p.Targets {
			worst = max(worst, setup.Scope.Check(tg).Verdict)
		}
		r := cmdscan.Scan(p.Command(), cmdscan.Env{Scope: setup.Scope, ReadFile: setup.ReadFile})
		if worst != c.want || r.Verdict != c.want {
			t.Errorf("%s %s: built %s, scanned %s %v, want %s\n%s", c.kind, c.target, worst, r.Verdict, r.Reasons, c.want, p.Command())
		}
	}
}

func TestFieldsAreChecked(t *testing.T) {
	setup := testSetup(t)
	for _, c := range []struct {
		kind   Kind
		fields map[string]string
	}{
		{ServiceScan, nil},
		{ServiceScan, map[string]string{"target": "-iR"}},
		{ServiceScan, map[string]string{"target": "10.0.0.5 10.0.0.6"}},
		{ServiceScan, map[string]string{"target": "10.0.0.5", "ports": "0"}},
		{ServiceScan, map[string]string{"target": "10.0.0.5", "ports": "70000"}},
		{ServiceScan, map[string]string{"target": "10.0.0.5", "ports": "1 -iR 5"}},
		{ServiceScan, map[string]string{"target": "10.0.0.5", "made_up": "1"}},
		{ServiceScan, map[string]string{"target": "10.1.0.0/23"}}, // 512 addresses
		{ServiceScan, map[string]string{"target": "10.1.0-1.*"}},
		{ServiceScan, map[string]string{"target": "2001:db8::/64"}},
		{ServiceScan, map[string]string{"target": "10.1.0.0/24", "ports": "65000"}}, // too long
		{ServiceScan, map[string]string{"target": "012.0.0.5"}},
		{FindHosts, map[string]string{"target": "10.1.0.0/19"}},
		{FullPortScan, map[string]string{"target": "10.1.0.0/30"}},
		{UDPScan, map[string]string{"target": "10.1.0.0/30"}},
		{DNSLookup, map[string]string{"name": "10.0.0.5"}},
		{DNSLookup, map[string]string{"name": "@8.8.8.8"}},
		{DNSLookup, map[string]string{"name": "app.acme.test", "type": "AXFR"}},
		{PageCheck, map[string]string{"url": "file:///etc/passwd"}},
		{PageCheck, map[string]string{"url": "http://a@10.0.0.5/"}},
		{PageCheck, map[string]string{"url": "http://10.0.0.[1-5]/"}},
		{PageCheck, map[string]string{"url": "http://nobody.test/"}}, // no address known
		{ContentDiscovery, map[string]string{"url": "http://10.0.0.5/?a=b"}},
		{ContentDiscovery, map[string]string{"url": "http://10.0.0.5/FUZZ"}},
		{ContentDiscovery, map[string]string{"url": "http://10.0.0.5/", "speed": "51"}},
		{KnownIssues, map[string]string{"url": "http://10.0.0.5/", "severity": "extreme"}},
		{Command, map[string]string{"target": "10.0.0.5"}},
	} {
		if p, err := Build(c.kind, c.fields, setup); err == nil {
			t.Errorf("%s %v built %v", c.kind, c.fields, p.Argv)
		}
	}
}

func TestNamesArePinnedToTheCheckedAddress(t *testing.T) {
	setup := testSetup(t)
	p, err := Build(PageCheck, map[string]string{"url": "https://app.acme.test/x"}, setup)
	if err != nil || !strings.Contains(p.Command(), "--resolve app.acme.test:443:203.0.113.5") {
		t.Errorf("%v, %v", p.Command(), err)
	}
	p, err = Build(ServiceScan, map[string]string{"target": "srv.acme.test"}, setup)
	if err != nil || strings.Contains(p.Command(), "srv.acme.test") || !slices.Contains(p.Argv, "203.0.113.7") || p.Targets[0].Host != "srv.acme.test" {
		t.Errorf("%v, %v", p.Command(), err)
	}
}

func TestExcludedPagesAreLeftOut(t *testing.T) {
	setup := testSetup(t, "10.0.0.0/8", "!http://10.0.0.5/admin")
	p, err := Build(ContentDiscovery, map[string]string{"url": "http://10.0.0.5/"}, setup)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(string(p.Files[0].Content), "\n"); slices.ContainsFunc(got, func(w string) bool { return w == "admin" || strings.HasPrefix(w, "admin/") }) ||
		!slices.Contains(got, "login") || !slices.Contains(got, "administrator") {
		t.Errorf("word list: %q", got)
	}
	if len(p.Notes) == 0 {
		t.Error("nobody is told that words were left out")
	}
	for _, c := range []struct {
		kind Kind
		url  string
		want scope.Verdict
	}{
		{PageCheck, "http://10.0.0.5/", scope.InScope}, {PageCheck, "http://10.0.0.5/admin/x", scope.Refused},
		{WebFingerprint, "http://10.0.0.5/", scope.InScope}, {KnownIssues, "http://10.0.0.5/", scope.Refused},
		{ContentDiscovery, "http://10.0.0.5/admin/", scope.Refused},
	} {
		p, err := Build(c.kind, map[string]string{"url": c.url}, setup)
		if err != nil {
			t.Fatal(err)
		}
		if d := setup.Scope.Check(p.Targets[0]); d.Verdict != c.want {
			t.Errorf("%s %s: %s", c.kind, c.url, d.Verdict)
		}
	}
}

func TestUnavailableActionsSayWhy(t *testing.T) {
	mac := Setup{OS: "darwin"}
	for k, want := range map[Kind]string{UDPScan: "Mac", KnownIssues: "templates", ServiceScan: ""} {
		got := k.Unavailable(mac, func(string) bool { return true })
		if (got == "") != (want == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q", k, got)
		}
	}
	if got := WebFingerprint.Unavailable(testSetup(t), func(string) bool { return false }); !strings.Contains(got, "whatweb") {
		t.Errorf("missing tool: %q", got)
	}
	p, err := Build(ServiceScan, map[string]string{"target": "10.0.0.5"}, Setup{OS: "darwin", Scope: testScope(t)})
	if err != nil || !slices.Contains(p.Argv, "--unprivileged") || slices.Contains(p.Argv, "-sS") {
		t.Errorf("%v, %v", p.Argv, err)
	}
}

func TestLongerScansTakeLonger(t *testing.T) {
	one, err1 := Build(ServiceScan, map[string]string{"target": "10.1.0.5"}, testSetup(t))
	many, err2 := Build(ServiceScan, map[string]string{"target": "10.1.0.0/24"}, testSetup(t))
	if err1 != nil || err2 != nil || one.Estimate >= many.Estimate || one.Rate != 50 || many.Rate != maxRate || one.Estimate < time.Second {
		t.Errorf("%v %v, %v %v, %v %v", one.Estimate, one.Rate, many.Estimate, many.Rate, err1, err2)
	}
}

// Typed by hand, templates could do anything, so -t is unclear. That must be the
// only thing the scanner does not know about the built command.
func TestScannerReadsTheRestOfKnownIssues(t *testing.T) {
	setup := testSetup(t)
	p, err := Build(KnownIssues, map[string]string{"url": "http://10.0.0.5/"}, setup)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(p.Argv, "-t")
	r := cmdscan.Scan(quote(slices.Concat(p.Argv[:i], p.Argv[i+2:])), cmdscan.Env{Scope: setup.Scope})
	if r.Verdict != scope.InScope {
		t.Errorf("%s %v", r.Verdict, r.Reasons)
	}
}

// A scan of a range with an exclusion in it is refused. The operator may choose
// the same scan with the excluded part left out, and the scanner must agree
// that it stays away.
func TestScanWithoutTheExcludedPart(t *testing.T) {
	setup := testSetup(t, "10.0.0.0/16", "!10.0.0.10", "!10.0.0.64/29", "!srv.acme.test", "2001:db8::/64")
	setup.Scope.Lookups["srv.acme.test"] = scope.Lookup{Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.99")}}
	all := setup.Scope.LeaveOut(scope.Range{First: netip.MustParseAddr("10.0.0.0"), Last: netip.MustParseAddr("10.0.0.255")})
	if want := []string{"10.0.0.10", "10.0.0.64/29", "10.0.0.99"}; !slices.Equal(all, want) {
		t.Fatalf("%q, want %q", all, want)
	}
	if none := setup.Scope.LeaveOut(scope.Range{First: netip.MustParseAddr("10.0.1.0"), Last: netip.MustParseAddr("10.0.1.255")}); len(none) != 0 {
		t.Errorf("%q", none)
	}
	for _, kind := range []Kind{FindHosts, ServiceScan} {
		for without, want := range map[string]scope.Verdict{
			"": scope.Refused, "nothing": scope.Refused, strings.Join(all, ","): scope.InScope, "10.0.0.10, 10.0.0.64/29 , 10.0.0.99": scope.InScope,
			"10.0.0.10,10.0.0.99": scope.Refused, "10.0.0.10,10.0.0.64/30,10.0.0.99": scope.Refused, "10.0.0.11": scope.Refused,
		} {
			p, err := Build(kind, map[string]string{"target": "10.0.0.0/24", "without": without}, setup)
			if err != nil {
				t.Errorf("%s without %q: %v", kind, without, err)
				continue
			}
			built := setup.Scope.Check(p.Targets[0]).Verdict
			r := cmdscan.Scan(p.Command(), cmdscan.Env{Scope: setup.Scope, ReadFile: setup.ReadFile})
			if built != want || r.Verdict != want {
				t.Errorf("%s without %q: built %s, scanned %s %v, want %s\n%s", kind, without, built, r.Verdict, r.Reasons, want, p.Command())
			}
		}
		// Only spellings that nmap reads the same way. It ignores the others.
		for _, bad := range []string{"10.10", "0x0a00000a", "::ffff:10.0.0.10", "fe80::1%eth0", "10.0.0.10,", ",", "-iR 5", "10.0.0.10 10.0.0.99", "srv.acme.test", "10.0.0.8-15", "10.0.0.65/29"} {
			if p, err := Build(kind, map[string]string{"target": "10.0.0.0/24", "without": bad}, setup); err == nil {
				t.Errorf("%s accepts leaving out %q: %s", kind, bad, p.Command())
			}
		}
	}
}
