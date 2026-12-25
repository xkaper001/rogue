package scope

import (
	"errors"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// EntryType says how an entry was written. The values match the database.
type EntryType string

// The entry types.
const (
	TypeIP       EntryType = "ip"
	TypeCIDR     EntryType = "cidr"
	TypeDomain   EntryType = "domain"
	TypeWildcard EntryType = "wildcard"
	TypeApp      EntryType = "app"
)

// Rule says whether an entry allows or excludes.
type Rule string

// The rules.
const (
	Include Rule = "include"
	Exclude Rule = "exclude"
)

// Covers says what may be tested at a name.
type Covers string

// The choices. WebsiteOnly is the default.
const (
	WebsiteOnly Covers = "website"
	WholeServer Covers = "server"
)

// Entry is one line of a scope revision.
type Entry struct {
	Type  EntryType
	Rule  Rule
	Value string // tidied text, safe to parse again

	Covers    Covers       // for names
	WebPorts  []uint16     // for names; empty means 80 and 443
	Confirmed []netip.Addr // for names: addresses the operator agreed to

	addrs Range  // ip, cidr, and an app at an address
	host  string // domain, wildcard (without "*."), and an app at a name
	page  string // app: the cleaned path, "/" for the whole site
}

// ParseEntry reads what an operator types. A leading "!" excludes.
func ParseEntry(s string) (Entry, error) {
	s = strings.TrimSpace(s)
	e := Entry{Rule: Include}
	if rest, ok := strings.CutPrefix(s, "!"); ok {
		e.Rule, s = Exclude, strings.TrimSpace(rest)
	}
	if strings.Contains(s, "://") {
		return parseApp(e, s)
	}
	if a, err := ParseAddr(s); err == nil {
		e.Type, e.Value, e.addrs = TypeIP, a.String(), Single(a)
		return e, nil
	} else if errors.Is(err, ErrAmbiguous) {
		return Entry{}, err
	}
	if strings.Contains(s, "/") {
		r, err := ParseCIDR(s)
		if err != nil {
			return Entry{}, err
		}
		_, bits, _ := strings.Cut(s, "/")
		if n, _ := strconv.Atoi(bits); r.First.Is4() && n > 32 {
			bits = strconv.Itoa(n - 96) // written as ::ffff:10.0.0.0/120
		}
		e.Type, e.Value, e.addrs = TypeCIDR, r.First.String()+"/"+bits, r
		return e, nil
	}
	name, wildcard := strings.CutPrefix(s, "*.")
	host, err := ParseHost(name)
	if err != nil {
		return Entry{}, err
	}
	e.Type, e.Value, e.host, e.Covers = TypeDomain, host, host, WebsiteOnly
	if wildcard {
		e.Type, e.Value = TypeWildcard, "*."+host
	}
	return e, nil
}

func parseApp(e Entry, s string) (Entry, error) {
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Entry{}, errors.New("write a web address like https://example.test/page")
	}
	port := uint16(80)
	switch u.Scheme {
	case "http":
	case "https":
		port = 443
	default:
		return Entry{}, errors.New("a web address starts with http:// or https://")
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return Entry{}, errors.New("that port number is not valid")
		}
		port = uint16(n)
	}
	page, ok := cleanPath(u.EscapedPath())
	if !ok {
		return Entry{}, errors.New("that page address is not valid")
	}
	e.Type, e.WebPorts, e.page, e.Covers = TypeApp, []uint16{port}, page, WebsiteOnly
	if a, err := ParseAddr(u.Hostname()); err == nil {
		e.addrs = Single(a)
	} else if errors.Is(err, ErrAmbiguous) {
		return Entry{}, err
	} else if e.host, err = ParseHost(u.Hostname()); err != nil {
		return Entry{}, err
	}
	u.Host = strings.ToLower(u.Host)
	e.Value = u.String()
	return e, nil
}

// ParseHost tidies a host name. Names must be plain ASCII, so that a lookalike
// letter can never pass for a real one.
func ParseHost(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	bad := errors.New("that is not an address or a name")
	if s == "" || len(s) > 253 {
		return "", bad
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", bad
		}
		for _, c := range []byte(l) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", bad
			}
		}
	}
	// A name ending in a number is a mistyped address.
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return "", bad
	}
	return s, nil
}

// matches reports whether the entry covers this exact name.
func (e Entry) matches(host string) bool {
	if e.Type == TypeWildcard {
		return strings.HasSuffix(host, "."+e.host)
	}
	return e.host != "" && e.host == host
}

func (e Entry) wholeSite() bool { return e.page == "" || e.page == "/" }

func (e Entry) webPorts() []uint16 {
	if len(e.WebPorts) == 0 {
		return []uint16{80, 443}
	}
	return e.WebPorts
}

// cleanPath turns a URL path into the form a server is likely to use: decoded,
// lower case, without "..", doubled slashes or ";" parameters.
func cleanPath(p string) (string, bool) {
	p, _, _ = strings.Cut(p, "?")
	p, _, _ = strings.Cut(p, "#")
	for i := 0; strings.Contains(p, "%"); i++ {
		decoded, err := url.PathUnescape(p)
		if err != nil || i == 5 {
			return "", false
		}
		p = decoded
	}
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i := range parts {
		parts[i], _, _ = strings.Cut(parts[i], ";")
	}
	return strings.ToLower(path.Clean("/" + strings.Join(parts, "/"))), true
}

func underPage(p, page string) bool {
	return page == "/" || p == page || strings.HasPrefix(p, page+"/")
}

// Range returns the addresses an entry was written with, if it has any.
func (e Entry) Range() (Range, bool) { return e.addrs, e.addrs.First.IsValid() }

// Host returns the name an entry was written with, if it has one.
func (e Entry) Host() string {
	if e.Type == TypeWildcard {
		return ""
	}
	return e.host
}

// Matches reports whether the entry covers a name.
func (e Entry) Matches(host string) bool { return e.matches(host) }
