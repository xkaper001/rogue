package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/parse"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/sift"
)

var tasks = []task{
	{name: "http1", steady: true, inputs: webInputs(oneInput), answers: webAnswers(burp.HTTP1, true)},
	{name: "http2", steady: true, inputs: webInputs(twoInput), answers: webAnswers(burp.HTTP2, false)},
	{name: "addr", inputs: addressInputs, answers: func(in []string) []string {
		a, err := scope.ParseAddr(in[0])
		if err != nil {
			return []string{row("error", err)}
		}
		return []string{row(a)}
	}},
	{name: "bounds", inputs: addressInputs, answers: func(in []string) []string {
		var out []any
		r, ok := scope.Bounds(in[0])
		out = append(out, ok)
		if ok {
			out = append(out, r.First, r.Last)
		}
		if r, err := scope.ParseCIDR(in[0]); err == nil {
			out = append(out, r, scope.Size(r))
		} else {
			out = append(out, err)
		}
		if p, err := scope.ParsePattern(in[0]); err == nil {
			out = append(out, p, scope.Size(p))
		} else {
			out = append(out, err)
		}
		return []string{row(out...)}
	}, known: func(in []string, want, got string) string {
		if strings.Contains(in[0], "%") && strings.Contains(in[0], "-") {
			return "a range of IPv6 addresses ends without the name of a network card"
		}
		return ""
	}},
	{name: "entry", inputs: func(m *maker) [][]string {
		return each(allValid(m.more(append(fromTests("scope"), entries...), 30000, pieces...)))
	}, answers: func(in []string) []string {
		host, err := scope.ParseHost(in[0])
		e, err2 := scope.ParseEntry(in[0])
		if err2 != nil {
			return []string{row(host, err, "error", err2)}
		}
		return []string{row(host, err, e.Type, e.Rule, e.Value, e.Host())}
	}, known: func(in []string, want, got string) string {
		if !strings.Contains(got, "\terror\t") {
			return ""
		}
		if strings.Contains(want, "\terror\t") {
			return "both refuse it, and give another reason"
		}
		if strings.Contains(in[0], "İ") {
			return "Blood does not read İ as an i"
		}
		return ""
	}},
	{name: "check", inputs: checkInputs, answers: checkAnswers},
	{name: "find", inputs: func(m *maker) [][]string {
		var out [][]string
		for _, s := range m.more(append(fromTests("scope"), findable...), 30000, append(findable, "\xff", "\x80", "é")...) {
			out = append(out, []string{strings.Join(m.some(entries, 6), "\n"), strings.Join(m.some(lookups, 3), "\n"), s, m.pick(targets)})
		}
		return out
	}, answers: func(in []string) []string {
		c := world(in[0], in[1], "")
		var out []any
		for _, s := range c.Finder().Find(in[2]) {
			out = append(out, fmt.Sprint(s[0], "-", s[1]))
		}
		return []string{row(append(out, scope.Mentions(valid(in[2]), in[3]))...)}
	}},
	{name: "names", inputs: func(m *maker) [][]string {
		var out [][]string
		for _, s := range m.more(append(fromTests("scope"), findable...), 20000, append(findable, "\xff", "é")...) {
			out = append(out, []string{s, strings.Join(append(m.some(roots, 3), "acme.test"), "\n")})
		}
		return out
	}, answers: func(in []string) []string {
		var out []any
		for _, n := range scope.Names(in[0], strings.Split(in[1], "\n")) {
			out = append(out, fmt.Sprint(n.From, "-", n.To, " ", n.Value, " ", n.Address))
		}
		return []string{row(out...)}
	}},
	{name: "when", inputs: whenInputs, answers: whenAnswers},
	{name: "secrets", inputs: func(m *maker) [][]string {
		return each(allValid(m.more(append(fromTests("redact"), secretive...), 20000, secretive...)))
	}, answers: func(in []string) []string { return []string{row(redact.Secrets(in[0]))} }},
	{name: "hide", inputs: func(m *maker) [][]string {
		values := allValid(append(fromTests("redact"), "s3cr3t/pass+word", "a b&c=d", "<é>\"x\"", "tab\there", "\u2028line", "pässwörd", "100%"))
		values = slices.DeleteFunc(values, func(s string) bool { return len(s) > 60 })
		var out [][]string
		for range 5000 {
			v := m.pick(values)
			h := redact.NewHider(map[string]string{"x": v})
			_ = h
			forms := []string{v, strings.ReplaceAll(v, "/", `\/`), strconv.Quote(v), "{{cred:x}}", "{{cred:X}}", valid(m.pick(values))}
			if b, err := json.Marshal(map[string]string{"a": v, "b": "u:" + v}); err == nil {
				forms = append(forms, string(b))
			}
			out = append(out, []string{v, valid(strings.Join(append(m.some(forms, 4), m.pick(forms)), m.pick([]string{"", " ", "\n", "="}))), m.pick(values)})
		}
		return out
	}, answers: func(in []string) []string {
		h := redact.NewHider(map[string]string{"x": in[0], "y": in[2]})
		text, found := h.Hide(in[1])
		return []string{row(text, found, redact.GoodName(in[0]))}
	}},
	{name: "sift", inputs: func(m *maker) [][]string {
		lines := append(fromTests("sift"), secretive...)
		lines = append(lines, "error: x", "line", "open port", strings.Repeat("é", 300), "a\rb", "erroré", "éopen", "CVE-٣", "exploité", "failed\u00a0x", "timed\vout", "CVE-2026-1", "[+] yes", "x\r")
		var out [][]string
		for range 2000 {
			out = append(out, []string{valid(strings.Join(m.some(lines, 60), "\n")), strconv.Itoa(200 + m.rnd.IntN(1500))})
		}
		return out
	}, answers: func(in []string) []string {
		most, _ := strconv.Atoi(in[1])
		text, cut := sift.Shorten(in[0], most, "E-001")
		return []string{row(text, cut)}
	}},
	{name: "parse", inputs: parseInputs, answers: func(in []string) []string {
		f := parse.Read(context.Background(), parse.Format(in[0]), strings.NewReader(in[1]), parse.Hint{Name: "app.test", URL: "http://app.test/x"})
		return []string{factsRow(f)}
	}, known: func(in []string, want, got string) string {
		if in[0] == "nmap" && strings.HasSuffix(got, "true") {
			return "Blood stops earlier in XML that is broken, and says that it did"
		}
		if in[0] != "nmap" && strings.Contains(in[1], "http") && strings.Contains(want, "]") && strings.HasSuffix(got, "true") {
			return "Blood does not read a name with ] in it"
		}
		if in[0] == "gobuster" && strings.Contains(in[1], "\xff") && strings.Contains(got, "%EF%BF%BD") {
			return "a bad byte in a path is written as the mark for one"
		}
		if in[0] == "ffuf" && strings.Count(in[1], `"url":`) > 1 && want == "true" {
			return "of a field that is there twice, Blood only looks at the last"
		}
		if strings.ReplaceAll(want, "\uFFFD", "") == strings.ReplaceAll(got, "\uFFFD", "") {
			return "Blood puts one mark for each bad byte, Go one for all in a row"
		}
		return ""
	}},
	{name: "sniff", inputs: func(m *maker) [][]string {
		var out [][]string
		for _, s := range m.more(outputs(), 10000, jsonBits...) {
			out = append(out, []string{s})
		}
		return out
	}, answers: func(in []string) []string {
		f, b, err := parse.Sniff([]byte(in[0]))
		if err != nil {
			return []string{row("error")}
		}
		if bytes.Equal(b, []byte(in[0])) {
			return []string{row(f, "the same")}
		}
		return []string{row(f, factsRow(parse.Read(context.Background(), f, bytes.NewReader(b), parse.Hint{})))}
	}},
}

func factsRow(f casefile.Facts) string {
	var out []any
	if !f.SeenAt.IsZero() {
		out = append(out, f.SeenAt.Unix())
	}
	for _, a := range f.Assets {
		out = append(out, a.Kind, a.Value)
	}
	for _, s := range f.Services {
		out = append(out, s.Host, s.Port, s.Protocol, s.State, s.Product, s.Version)
	}
	for _, p := range f.Pages {
		out = append(out, p.Site, p.URL, p.Status, p.Size, p.Title, p.Redirect, strings.Join(p.Technologies, ","))
	}
	for _, l := range f.Leads {
		out = append(out, l.Site, l.Title, l.Severity)
	}
	for _, a := range f.Addresses {
		out = append(out, a.Name, a.Address)
	}
	return row(append(out, f.Incomplete)...)
}

var (
	pieces = strings.Split("0 1 9 10 255 256 . .. : :: / // - * , ! x 0x 010 a é ％ % %2e %25 @ # ? ; \\ [ ] _ http https :// .test *. ffff: %en0 24 32 33 128", " ")

	addressSeeds = []string{"10.0.0.10", "10.10", "0x0a00000a", "167772170", "012.0.0.1", "::1", "::ffff:10.0.0.10", "2001:db8::1", "fe80::1%en0",
		"10.0.0.0/24", "::ffff:10.0.0.0/120", "2001:db8::/126", "10.0.0.1-20", "10.0-3.*.1,5", "10.0.0.-9", "10.0.0.1-10.0.0.9", "2001:db8::1-2001:db8::9",
		"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "0xA.0.0.0xa", "0", "4294967295"}

	entries = []string{"10.0.0.0/24", "!10.0.0.10", "!10.0.0.64/28", "10.0.0.0", "10.0.0.255", "!2001:db8::10", "2001:db8::/64", "acme.test", "app.acme.test", "sub.db.acme.test",
		"!db.acme.test", "*.acme.test", "!*.dev.acme.test", "!https://app.acme.test/admin", "https://app.acme.test/shop", "http://10.0.0.5:8080", "!http://10.0.0.5/pay",
		"!https://app.acme.test/", "!http://10.0.0.9", "10.0.9.0/31", "0.0.0.0/0", "!10.0.0.0/25", "203.0.113.0/24", "!*.acme.test", "https://a.test:8443/x%20y/../z",
		"http://[2001:db8::1]/", "https://App.acme.test/Payments/?", "a_b.test", "xn--bcher-kva.test", "https://user:pw@a.test/", "https://a.test/#x", "https://a.test:0/"}

	lookups = []string{"app.acme.test=203.0.113.1", "app.acme.test=10.0.0.5", "db.acme.test=10.0.0.77", "acme.test=203.0.113.1,10.0.0.9", "old.acme.test=10.0.0.10",
		"x.dev.acme.test=10.0.0.20", "app.acme.test=203.0.113.1;cdn.hosting.test", "db.acme.test=10.0.0.77;;old", "app.acme.test=", "app.acme.test=::ffff:10.0.0.5", "acme.test=127.0.0.1"}

	targets = []string{"10.0.0.5", "10.0.0.10", "10.0.0.0/24", "10.0.0.1-9", "10.0.0-3.5", "10.0.0.0", "10.0.0.255", "203.0.113.1", "2001:db8::5", "2001:db8::/64", "0.0.0.0/0",
		"app.acme.test", "acme.test", "db.acme.test", "www.acme.test", "a.dev.acme.test", "other.test", "APP.acme.test.", "é.test", "", "10.0.0.7", "10.0.0.77", "10.0.9.0"}

	paths = []string{"", "/", "/admin", "/Admin/x", "/shop/cart", "/shop/../admin", "/%61dmin", "/%2561dmin", "/a;b/admin", "//admin", "/pay", "/%zz", "/x?y", "/a\\..\\admin", "/%c3%89"}

	roots = []string{"acme.test", "app.acme.test", "lab.test", "test"}

	findable = []string{"10.0.0.10", "10.0.0.70", "010.0.0.10", "10.0.0.0/24", "10.0.0.64/28", "10.0.0.10/24", "167772170", "0x0a00000a", "0x0a.0.0.10", "10-0-0-10", "10.0.0.10.in-addr.arpa",
		"2001:db8::10", "2001:DB8:0:0::10", "::ffff:10.0.0.10", "db.acme.test", "www.db.acme.test", "a.dev.acme.test", "https://app.acme.test/admin/x?y", "app.acme.test:443/%61dmin", "/admin", "/pay/x",
		"http://10.0.0.5/pay", "old.acme.test", " ", "\n", ".", ":", "-", "/", "1", "0", "a", "_", "%", "[", "]", "\"", "'", "=", "sub.db.acme.test", "fe80::1%en0", "::",
		"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"}

	secretive = []string{"password", "token", "secret_key", "api-key", "pass", "pin", "=", ":", ": ", " = ", "=>", "\"", "'", "\\\"", "\\", "\n", "\r\n", " ", "-p", "-u", "--password", "Authorization", "Cookie: a=b",
		"Bearer aBc123DeF456", "Basic YWRtaW46YWRtaW4=", "hydra -l a", "mysql ", "<", ">", "<token>x</token>", "name=", "value=", "{{cred:lab}}", "[hidden]", "://a:b@c", "/", "é", "ſ", "K", "a@b.co", "0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b",
		"$6$abc$def", "eyJabcdefg.abcdefgh.ijk", "%3D", "&", "x", "hunter2", "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----", "C\\admin:pw", "net ", "a%b", "::", "\v", "\u00a0", "٣", ";", ",", "."}

	jsonBits = []string{"\"", "{", "}", "[", "]", ",", ":", "\\", "\\u0041", "\\ud800", "null", "true", "1", "-1", "1.5", "1e3", "x", " ", "\n", "\r", "<", ">", "&lt;", "&#65;", "&#x1b;", "&x;", "/", "\xff", "é", "\u202e", "\x1b", "=", "'", "http://", "(", ")", "A"}
)

func addressInputs(m *maker) [][]string {
	return each(allValid(m.more(append(fromTests("scope"), addressSeeds...), 60000, pieces...)))
}

// world reads the scope of a question: entries, lookups such as
// "name=addr,addr;alias;old", and the addresses of the tools host.
func world(entries, lookups, host string) scope.Context {
	c := scope.Context{Lookups: map[string]scope.Lookup{}}
	for _, s := range strings.Split(entries, "\n") {
		text, agreed, _ := strings.Cut(s, " = ")
		if e, err := scope.ParseEntry(text); err == nil {
			e.Confirmed = addrs(agreed)
			if strings.HasSuffix(s, " server") {
				e.Covers = scope.WholeServer
			}
			c.Entries = append(c.Entries, e)
		}
	}
	for _, s := range strings.Split(lookups, "\n") {
		if name, rest, ok := strings.Cut(s, "="); ok {
			f := append(strings.Split(rest, ";"), "", "")
			c.Lookups[name] = scope.Lookup{Addrs: addrs(f[0]), Alias: f[1], Stale: f[2] != ""}
		}
	}
	c.ToolsHost = addrs(host)
	return c
}

func addrs(s string) (out []netip.Addr) {
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if a, err := netip.ParseAddr(x); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func checkInputs(m *maker) [][]string {
	var out [][]string
	for range 60000 {
		list := m.some(entries, 7)
		for i := range list {
			switch m.rnd.IntN(6) {
			case 0:
				list[i] += " = 203.0.113.1,10.0.0.5"
			case 1:
				list[i] += " = 203.0.113.1 server"
			}
		}
		host := ""
		if m.rnd.IntN(4) == 0 {
			host = "10.0.0.7,203.0.113.1"
		}
		flags := ""
		for _, f := range "wanso" {
			if m.rnd.IntN(3) == 0 {
				flags += string(f)
			}
		}
		ports := ""
		if m.rnd.IntN(3) > 0 {
			ports = m.pick([]string{"80", "443", "8080", "80,443", "22"})
		}
		out = append(out, []string{strings.Join(list, "\n"), strings.Join(m.some(lookups, 4), "\n"), host, m.pick(targets), flags, ports, m.pick(paths)})
	}
	return out
}

func checkAnswers(in []string) []string {
	c := world(in[0], in[1], in[2])
	t := scope.Target{Web: strings.Contains(in[4], "w"), AvoidsPages: strings.Contains(in[4], "a"), NameOnly: strings.Contains(in[4], "n"), Path: in[6]}
	for _, p := range strings.Split(in[5], ",") {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			t.Ports = append(t.Ports, uint16(n))
		}
	}
	if r, err := scope.ParseCIDR(in[3]); err == nil {
		t.Addrs = r
	} else if a, err := scope.ParseAddr(in[3]); err == nil {
		t.Addrs = scope.Single(a)
	} else if p, err := scope.ParsePattern(in[3]); err == nil {
		t.Addrs = p
	} else {
		t.Host = in[3]
	}
	if strings.Contains(in[4], "s") {
		t.Except = []scope.Range{{First: netip.MustParseAddr("10.0.0.10"), Last: netip.MustParseAddr("10.0.0.10")}}
	}
	d := c.Check(t)
	var left []string
	if t.Addrs != nil {
		left = c.LeaveOut(t.Addrs)
	}
	why, _ := c.Mentions(in[3])
	return []string{row(d.Verdict, d.Reason, d.Warnings, d.NotTested, left, why)}
}

func whenInputs(m *maker) [][]string {
	zones := []string{"Europe/Paris", "America/New_York", "Asia/Kolkata", "UTC", "Australia/Lord_Howe", "America/Sao_Paulo", "Pacific/Apia", "Africa/Casablanca"}
	pick := func(r *rand.Rand, n int) string { return strconv.Itoa(r.IntN(n)) }
	var out [][]string
	for range 30000 {
		now := 1700000000 + m.rnd.Int64N(200000000)
		if m.rnd.IntN(3) == 0 { // near a change of the clocks
			now = m.pickTime() + m.rnd.Int64N(400000) - 200000
		}
		expires := ""
		if m.rnd.IntN(3) == 0 {
			expires = strconv.FormatInt(now+m.rnd.Int64N(2000000)-400000, 10)
		}
		start, end := m.rnd.IntN(25)*3600, m.rnd.IntN(26)*3600
		if m.rnd.IntN(3) == 0 {
			start, end = m.rnd.IntN(90000), m.rnd.IntN(90000)
		}
		out = append(out, []string{m.pick([]string{"client", "client", "own_lab", "training", "none", ""}), expires, pick(m.rnd, 129), strconv.Itoa(start), strconv.Itoa(end), m.pick(zones), strconv.FormatInt(now, 10)})
	}
	return out
}

func (m *maker) pickTime() int64 {
	return []int64{1774746000, 1792891200, 1772953200, 1793512800, 1775314800, 1806195600}[m.rnd.IntN(6)]
}

func whenAnswers(in []string) []string {
	n := func(s string) int64 { v, _ := strconv.ParseInt(s, 10, 64); return v }
	zone, err := time.LoadLocation(in[5])
	if err != nil {
		fail(err.Error())
	}
	t := scope.Terms{Permission: scope.Permission(in[0]), Hours: &scope.Hours{Days: scope.DaySet(n(in[2])), Start: time.Duration(n(in[3])) * time.Second, End: time.Duration(n(in[4])) * time.Second, Location: zone}}
	if in[1] != "" {
		t.Expires = time.Unix(n(in[1]), 0)
	}
	now := time.Unix(n(in[6]), 0)
	show := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return strconv.FormatInt(t.Unix(), 10)
	}
	until, err := t.Allowed(now)
	at, ok := t.Opens(now)
	if !ok {
		at = time.Time{}
	}
	if err != nil {
		return []string{row("no", err, show(at))}
	}
	return []string{row(show(until), show(at))}
}

func outputs() []string {
	var out []string
	for _, s := range fromTests("parse") {
		if len(s) > 20 {
			out = append(out, s)
		}
	}
	head := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" args=\"nmap -sV\">\n"
	host := "<host endtime=\"1798173789\"><status state=\"up\" reason=\"syn-ack\"/><address addr=\"10.0.0.5\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\" product=\"A &amp; B\" version=\"2.4\"/></port><port protocol=\"udp\" portid=\"53\"><state state=\"open|filtered\"/></port></ports></host>\n"
	end := "<runstats><finished time=\"1\"/></runstats></nmaprun>"
	return append(out, head+host+end, head+host+host, head+end, head+"<!-- x --><![CDATA[y]]>"+host+end)
}

func parseInputs(m *maker) [][]string {
	formats := []string{"nmap", "ffuf", "nuclei", "gobuster", "dig", "page", "whatweb"}
	seeds := outputs()
	var out [][]string
	for _, s := range seeds {
		for _, f := range formats {
			out = append(out, []string{f, s})
		}
	}
	for range 40000 {
		s := m.change(seeds, jsonBits)
		f := m.pick(formats)
		switch { // mostly the format it is meant for
		case m.rnd.IntN(10) == 0:
		case strings.Contains(s, "nmaprun"):
			f = "nmap"
		case strings.Contains(s, "template"):
			f = "nuclei"
		case strings.Contains(s, "plugins"):
			f = "whatweb"
		case strings.Contains(s, "HTTP/"):
			f = "page"
		case strings.Contains(s, "[+]") || strings.Contains(s, "(Status"):
			f = "gobuster"
		case strings.Contains(s, "IN"):
			f = "dig"
		case strings.Contains(s, "{"):
			f = "ffuf"
		}
		out = append(out, []string{f, s})
	}
	return out
}
