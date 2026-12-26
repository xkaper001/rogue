package scope

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func finder(t testing.TB, lookups map[string]Lookup, entries ...string) *Finder {
	t.Helper()
	c := Context{Lookups: lookups}
	for _, s := range entries {
		e, err := ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		c.Entries = append(c.Entries, e)
	}
	return c.Finder()
}

func hidden(f *Finder, text string) string {
	var b strings.Builder
	last := 0
	for _, s := range f.Find(text) {
		b.WriteString(text[last:s[0]] + "#")
		last = s[1]
	}
	return b.String() + text[last:]
}

func TestFind(t *testing.T) {
	f := finder(t, map[string]Lookup{"old.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.10")}}, "app.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.10")}},
		"db.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}},
		"10.0.0.0/24", "!10.0.0.10", "!10.0.0.64/28", "!2001:db8::10", "acme.test", "app.acme.test", "sub.db.acme.test", "!db.acme.test", "!*.dev.acme.test", "!https://app.acme.test/admin")
	for in, want := range map[string]string{
		"host 10.0.0.10 is up":                    "host # is up",
		"10.0.0.10:445 and 10.0.0.100, 10.0.0.1":  "#:445 and 10.0.0.100, 10.0.0.1",
		"110.0.0.10 10.0.0.101":                   "110.0.0.10 10.0.0.101",
		"http://10.0.0.10/index":                  "http://#/index",
		"http://10.0.0.10/24":                     "http://#",
		"scope 10.0.0.0/24":                       "scope 10.0.0.0/24",
		"left out 10.0.0.64/28, 10.0.0.70":        "left out #, #",
		"10.0.0.1-10.0.0.20":                      "10.0.0.1-10.0.0.20",
		"10.0.0.10-20":                            "#-20",
		"scan_10.0.0.10.xml":                      "scan_#.xml",
		"010.0.0.10 is read in two ways":          "# is read in two ways",
		"167772170 0x0a00000a 0x0a.0.0.10":        "# # #",
		"10.0.0.10.in-addr.arpa":                  "#",
		"70.0.0.10.in-addr.arpa":                  "#",
		"ip-10-0-0-10.ec2.internal":               "ip-#.ec2.internal",
		"[2001:db8::10]:443 2001:DB8:0:0::10":     "[#]:443 #",
		"from 2001:db8::10.":                      "from #.",
		"addr:2001:db8::10":                       "addr:#",
		"2001:db8::11":                            "2001:db8::11",
		"::ffff:10.0.0.10":                        "#",
		"at 192.0.2.7":                            "at #",
		"DB.acme.test, old.acme.test.":            "#, #.",
		"app.acme.test acme.test":                 "app.acme.test acme.test",
		"mydb.acme.test db.acme.testing":          "mydb.acme.test db.acme.testing",
		"www.db.acme.test sub.db.acme.test":       "# sub.db.acme.test",
		"a.b.dev.acme.test dev.acme.test":         "# dev.acme.test",
		"https://app.acme.test/admin/users?x=1 a": "https://# a",
		"https://app.acme.test/%61dmin":           "https://#",
		"https://app.acme.test/administrator":     "https://app.acme.test/administrator",
		"GET /admin/x HTTP/1.1":                   "GET # HTTP/1.1",
		"/home/admin":                             "/home/admin",
		"port 80, version 10.10, 1.2.3":           "port 80, version 10.10, 1.2.3",
	} {
		if got := hidden(f, in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	if got := finder(t, nil, "10.0.0.0/24").Find("10.0.0.10"); got != nil {
		t.Error(got)
	}
	six := "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
	if got := hidden(f, six); got != "#" {
		t.Error(got)
	}
}

// Whatever stands around it, an excluded address is found.
func FuzzFind(f *testing.F) {
	for _, s := range []string{"", " ", "\"", "a", "/", "://", "-", ".", "é", "İ", ":", "[", "_", "%"} {
		f.Add(s, s)
	}
	x := finder(f, nil, "10.0.0.0/24", "!10.0.0.10", "!db.acme.test", "!2001:db8::10")
	f.Fuzz(func(t *testing.T, before, after string) {
		for _, word := range []string{"10.0.0.10", "db.acme.test"} {
			text := before + " " + word + " " + after
			found := false
			last := 0
			for _, s := range x.Find(text) {
				if s[0] < last || s[1] > len(text) || s[0] >= s[1] {
					t.Fatalf("%q: %v", text, s)
				}
				last = s[1]
				found = found || s[0] <= len(before)+1 && s[1] >= len(before)+1+len(word)
			}
			if !found {
				t.Errorf("%q: missed", text)
			}
		}
	})
}

// Evidence can be megabytes of anything, so no text may take long.
func TestFindIsQuick(t *testing.T) {
	x := finder(t, nil, "10.0.0.0/24", "!10.0.0.10", "!db.acme.test", "!*.dev.acme.test", "!2001:db8::10", "!https://app.acme.test/a")
	for _, part := range []string{":", "1.", "1:", "10.0.0.10", ".dev.acme.test", "a.", "db.acme.test/", "/a", "app.acme.test/", "::", "0-", "f:"} {
		start := time.Now()
		x.Find(strings.Repeat(part, (1<<15)/len(part)))
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("32 KB of %q took %s", part, d)
		}
	}
}

func TestNamesInText(t *testing.T) {
	text := "App.acme.test at 10.0.0.5:80 and http://acme.test/x, xacme.test, 127.0.0.1 255.255.255.0 fe80::1 a.b.acme.test. 10.0.0.0/24 1.2"
	var got []string
	for _, n := range Names(text, []string{"acme.test", "app.acme.test"}) {
		got = append(got, text[n.From:n.To]+"="+n.Value)
	}
	want := "App.acme.test=app.acme.test 10.0.0.5=10.0.0.5 acme.test=acme.test fe80::1=fe80::1 a.b.acme.test=a.b.acme.test 10.0.0.0=10.0.0.0"
	if s := strings.Join(got, " "); s != want {
		t.Errorf("\n got %s\nwant %s", s, want)
	}
}
