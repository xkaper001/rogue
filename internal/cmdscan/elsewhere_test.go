package cmdscan

import (
	"net/netip"
	"testing"

	"github.com/xkaper001/rogue/internal/scope"
)

func TestElsewhere(t *testing.T) {
	entry := func(s string) scope.Entry {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	env := Env{Scope: scope.Context{Entries: []scope.Entry{entry("10.0.0.0/24"), entry("app.acme.test"), entry("!10.0.0.10")}}}
	known := []Host{{Name: "10.0.0.5"}, {Name: "10.0.0.8"}, {Name: "app.acme.test", Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}},
		{Name: "dev.acme.test", Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}}, {Name: "payroll"}}
	for command, want := range map[string]string{
		"curl http://10.0.0.5/":                                  "",
		"curl http://10.0.0.5/index.php?page=2":                  "",
		"curl -A Mozilla/5.0 http://10.0.0.5/":                   "",
		"curl http://app.acme.test/203.0.113.5":                  "",
		"curl http://10.0.0.5/?site=dev.acme.test":               "", // the same machine
		"nmap 10.0.0.0/24 --exclude 10.0.0.10":                   "",
		"nmap 10.0.0.5 10.0.0.8":                                 "",
		"echo 10.0.0.8":                                          "", // it reaches nobody
		"curl http://10.0.0.5/?from=10.0.0.8":                    "10.0.0.8",
		"curl http://10.0.0.5/?from=10.0.0.'8'":                  "10.0.0.8",
		"curl http://10.0.0.5/?from=10%2e0%2e0%2e8":              "10.0.0.8",
		"curl http://10.0.0.5/?from=10%252e0%252e0%252e8":        "10.0.0.8",
		"curl http://10.0.0.5/?from=167772168":                   "10.0.0.8",
		"curl http://10.0.0.5/?next=http://198.51.100.7/":        "198.51.100.7",
		"curl http://10.0.0.5/?next=http://elsewhere.test/":      "elsewhere.test",
		"curl http://10.0.0.5/?next=http%3A%2F%2Felsewhere.test": "elsewhere.test",
		"curl http://10.0.0.5/?q=2001:db8::1":                    "2001:db8::1",
		"curl http://10.0.0.5/?name=APP.acme.test":               "app.acme.test",
		"curl http://app.acme.test/?name=x.app.acme.test":        "x.app.acme.test",
		"curl http://10.0.0.5/payroll":                           "payroll",
	} {
		if got := Scan(command, env).Elsewhere(command, known); got != want {
			t.Errorf("%s: %q, want %q", command, got, want)
		}
	}
}
