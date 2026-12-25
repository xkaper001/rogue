package scope

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Verdict is the answer for a target or a command, from best to worst. The
// worst answer always wins.
type Verdict int

const (
	// InScope means it may be tested.
	InScope Verdict = iota
	// Pending means the operator has to decide first.
	Pending
	// NotApproved means nobody has said it may be tested.
	NotApproved
	// Unclear means Rogue cannot tell what would be reached.
	Unclear
	// Refused means it touches an exclusion or breaks a limit of the scope.
	Refused
)

func (v Verdict) String() string {
	return [...]string{"in scope", "needs review", "not approved", "unclear", "refused"}[v]
}

// Lookup is what a name lookup found.
type Lookup struct {
	Addrs []netip.Addr
	Alias string // the name it points to, if it is a CNAME
	Stale bool   // the lookup failed, and these are the last known addresses
}

// Context is everything a decision depends on.
type Context struct {
	Entries []Entry
	// Lookups holds a result for each name, in lower case. It must include
	// every excluded name, and every name seen under an excluded wildcard.
	Lookups   map[string]Lookup
	ToolsHost []netip.Addr // the tools host's own addresses
}

// Target is one thing an action would reach: addresses, or a name.
type Target struct {
	Addrs  Addrs
	Except []Range // addresses the tool was told to leave out
	Host   string

	Web         bool     // only web requests, to Ports
	Ports       []uint16 // TCP. Empty means unknown or many
	Path        string   // the page asked for, if known
	AvoidsPages bool     // the action promises to ask only for Path
	NameOnly    bool     // the name is only mentioned, as in a Host header
}

func (t Target) String() string {
	if t.Host != "" {
		return t.Host
	}
	if t.Addrs != nil {
		return t.Addrs.String()
	}
	return "no target"
}

// Decision explains a verdict.
type Decision struct {
	Verdict   Verdict
	Reason    string
	Warnings  []string
	NotTested []netip.Addr // in the target, but blocked by the gateway
}

func decide(v Verdict, format string, args ...any) Decision {
	return Decision{Verdict: v, Reason: fmt.Sprintf(format, args...)}
}

// Check decides whether a target may be reached. Permission and testing times
// are separate: see Terms.
func (c Context) Check(t Target) Decision {
	var d Decision
	switch {
	case t.Host != "":
		host, err := ParseHost(t.Host)
		if err != nil {
			return decide(NotApproved, "%q is not a name Rogue can check", t.Host)
		}
		t.Host = host
		d = c.checkName(t)
	case t.Addrs != nil:
		d = c.checkAddrs(t)
	default:
		return decide(NotApproved, "there is no target")
	}
	if t.NameOnly {
		return d
	}
	for _, e := range c.Entries {
		if e.Rule != Exclude || e.Type != TypeDomain && (e.Type != TypeApp || e.host == "") {
			continue
		}
		l := c.Lookups[e.host]
		if l.Stale && len(l.Addrs) > 0 {
			d.Warnings = append(d.Warnings, fmt.Sprintf("%s could not be looked up, so its last known addresses are blocked", e.host))
		}
		if len(l.Addrs) == 0 && d.Verdict < Pending {
			d.Verdict = Pending
			d.Reason = fmt.Sprintf("the address of %s, which is excluded, is not known", e.host)
		}
	}
	return d
}

type exclusion struct {
	Range
	name string // how to write it
	why  string
}

// exclusions lists every address that must never be reached.
func (c Context) exclusions() []exclusion {
	var out []exclusion
	for _, e := range c.Entries {
		if e.Rule != Exclude || !e.wholeSite() {
			continue
		}
		if e.addrs.First.IsValid() {
			out = append(out, exclusion{e.addrs, e.Value, e.Value + " is excluded"})
			continue
		}
		for name, l := range c.Lookups {
			if !e.matches(name) {
				continue
			}
			why := name + " is excluded"
			if l.Stale {
				why = "a last known address of " + name + " is excluded"
			}
			for _, a := range l.Addrs {
				a = a.Unmap().WithZone("")
				out = append(out, exclusion{Single(a), a.String(), why})
			}
		}
	}
	return out
}

func (c Context) excluded(t Target) (Decision, bool) {
	for _, x := range c.exclusions() {
		if t.Addrs.Overlaps(x.Range) && !x.Within(t.Except) {
			if t.Addrs.String() == x.name {
				return decide(Refused, "%s", x.why), true
			}
			return decide(Refused, "%s includes %s, and %s", t.Addrs, x.Range, x.why), true
		}
	}
	return Decision{}, false
}

// LeaveOut lists the exclusions a scan of a would touch, written as addresses
// and CIDR ranges.
func (c Context) LeaveOut(a Addrs) []string {
	var out []string
	for _, x := range c.exclusions() {
		if a.Overlaps(x.Range) {
			out = append(out, x.name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// included returns the ranges allowed as addresses.
func (c Context) included() []Range {
	var out []Range
	for _, e := range c.Entries {
		if e.Rule == Include && (e.Type == TypeIP || e.Type == TypeCIDR) {
			out = append(out, e.addrs)
		}
	}
	return out
}

func (c Context) ownEntry(a netip.Addr) bool {
	return slices.ContainsFunc(c.Entries, func(e Entry) bool {
		return e.Rule == Include && e.Type == TypeIP && e.addrs.First == a
	})
}

// gatewayBlocks lists addresses inside scope that the gateway still drops:
// both ends of a range, and the tools host itself.
func (c Context) gatewayBlocks() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, e := range c.Entries {
		if e.Rule != Include || e.Type != TypeCIDR {
			continue
		}
		first, last := e.addrs.First, e.addrs.Last
		if first == last || first.Next() == last {
			continue // too small to have a network or broadcast address
		}
		for _, a := range []netip.Addr{first, last} {
			out[a] = fmt.Sprintf("%s is at the end of %s, and some networks pass it on to every machine", a, e.Value)
		}
	}
	for _, a := range c.ToolsHost {
		a = a.Unmap().WithZone("")
		out[a] = fmt.Sprintf("%s is the tools host itself", a)
	}
	for a := range out {
		if c.ownEntry(a) {
			delete(out, a)
		}
	}
	return out
}

func (c Context) checkAddrs(t Target) Decision {
	if d, bad := c.excluded(t); bad {
		return d
	}
	single, isSingle := singleAddr(t.Addrs)
	if d, bad := c.excludedPage(t, func(e Entry) bool {
		return e.addrs.First.IsValid() && t.Addrs.Overlaps(e.addrs) ||
			slices.ContainsFunc(c.Lookups[e.host].Addrs, func(a netip.Addr) bool { return t.Addrs.Overlaps(Single(a.Unmap().WithZone(""))) })
	}); bad {
		return d
	}
	allowed := slices.Concat(c.included(), t.Except)
	if !t.Addrs.Within(allowed) {
		if !isSingle {
			return decide(NotApproved, "%s includes addresses outside the scope", t.Addrs)
		}
		return c.checkOutsideAddr(t, single)
	}
	d := Decision{Verdict: InScope}
	for a, why := range c.gatewayBlocks() {
		if isSingle && a == single {
			return decide(NotApproved, "%s. Add that address on its own to allow it", why)
		}
		if t.Addrs.Overlaps(Single(a)) && !Single(a).Within(t.Except) {
			d.NotTested = append(d.NotTested, a)
		}
	}
	slices.SortFunc(d.NotTested, netip.Addr.Compare)
	return d
}

func singleAddr(a Addrs) (netip.Addr, bool) {
	r, ok := a.(Range)
	return r.First, ok && r.First == r.Last
}

// checkOutsideAddr handles one address that no address entry covers.
func (c Context) checkOutsideAddr(t Target, a netip.Addr) Decision {
	for _, e := range c.Entries {
		if e.Rule == Include && e.Type == TypeApp && e.addrs.Contains(a) && allowsWeb(e, t) {
			return Decision{Verdict: InScope}
		}
	}
	for name, l := range c.Lookups {
		if slices.Contains(l.Addrs, a) && slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Rule == Include && e.matches(name) }) {
			return decide(Pending, "%s belongs to %s, but the address itself has not been approved", a, name)
		}
	}
	return decide(NotApproved, "%s is not in scope", a)
}

func (c Context) checkName(t Target) Decision {
	lookup, known := c.Lookups[t.Host]
	alias, _ := ParseHost(lookup.Alias)
	var in *Entry
	for i, e := range c.Entries {
		switch {
		case e.Rule == Exclude && e.wholeSite():
			if e.matches(t.Host) || alias != "" && e.matches(alias) {
				return decide(Refused, "%s is excluded", e.Value)
			}
		case e.Rule == Include && e.matches(t.Host):
			// An exact name says more than a wildcard, and a site with a
			// matching page more than one without.
			if in == nil || in.Type == TypeWildcard || in.Type == TypeApp && !allowsWeb(*in, t) {
				in = &c.Entries[i]
			}
		}
	}
	for _, a := range lookup.Addrs {
		if d, bad := c.excluded(Target{Addrs: Single(a.Unmap().WithZone(""))}); bad && !t.NameOnly {
			return decide(Refused, "%s is at %s. %s", t.Host, a, d.Reason)
		}
	}
	if d, bad := c.excludedPage(t, func(e Entry) bool {
		return e.matches(t.Host) || slices.ContainsFunc(lookup.Addrs, func(a netip.Addr) bool { return e.addrs.Contains(a.Unmap().WithZone("")) })
	}); bad {
		return d
	}
	if in == nil {
		return decide(NotApproved, "%s is not in scope", t.Host)
	}
	if in.Covers != WholeServer && !t.NameOnly {
		if !t.Web || len(t.Ports) == 0 {
			return decide(Refused, "only the website may be tested at %s, not the rest of the server", t.Host)
		}
		for _, p := range t.Ports {
			if !slices.Contains(in.webPorts(), p) {
				return decide(Refused, "only the website may be tested at %s, and port %d is not part of it", t.Host, p)
			}
		}
		if in.Type == TypeApp && !allowsWeb(*in, t) {
			return decide(NotApproved, "only %s is in scope at %s", in.Value, t.Host)
		}
	}
	if t.NameOnly {
		return Decision{Verdict: InScope}
	}
	if !known || len(lookup.Addrs) == 0 {
		return decide(Pending, "%s has not been looked up", t.Host)
	}
	return c.checkResolved(t.Host, alias, lookup, *in)
}

// checkResolved makes sure a name leads only where the operator agreed.
func (c Context) checkResolved(host, alias string, l Lookup, in Entry) Decision {
	d := Decision{Verdict: InScope}
	for _, a := range l.Addrs {
		a = a.Unmap().WithZone("")
		// An address that is in scope in its own right needs no confirming.
		if c.checkAddrs(Target{Addrs: Single(a)}).Verdict == InScope {
			continue
		}
		if why := c.neverByName(a); why != "" {
			return decide(NotApproved, "%s points to %s, %s", host, a, why)
		}
		if slices.Contains(in.Confirmed, a) {
			continue
		}
		if alias != "" && !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Rule == Include && e.matches(alias) }) {
			d = decide(Pending, "%s is another name for %s, which is probably someone else's service", host, alias)
		} else {
			d = decide(Pending, "%s now points to %s, which has not been confirmed", host, a)
		}
	}
	return d
}

// special holds addresses a name must never lead to, beyond those netip knows.
var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "240.0.0.0/4",
		"168.63.129.16/32", // cloud metadata outside the usual ranges
		// IPv6 ranges that carry an IPv4 address inside
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func (c Context) neverByName(a netip.Addr) string {
	for _, h := range c.ToolsHost {
		if h.Unmap().WithZone("") == a {
			return "the tools host itself"
		}
	}
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return "a private or special address that is not in scope itself"
	}
	return ""
}

// allowsWeb reports whether a web target stays inside an app entry.
func allowsWeb(e Entry, t Target) bool {
	if !t.Web || len(t.Ports) == 0 {
		return false
	}
	for _, p := range t.Ports {
		if !slices.Contains(e.webPorts(), p) {
			return false
		}
	}
	if e.wholeSite() {
		return true
	}
	p, ok := cleanPath(t.Path)
	return ok && underPage(p, e.page)
}

// excludedPage refuses anything that might touch an excluded page.
func (c Context) excludedPage(t Target, sameSite func(Entry) bool) (Decision, bool) {
	if !t.Web && t.Host == "" {
		return Decision{}, false
	}
	for _, e := range c.Entries {
		if e.Rule != Exclude || e.wholeSite() || !sameSite(e) {
			continue
		}
		if !t.AvoidsPages {
			return decide(Refused, "%s is excluded, and Rogue cannot be sure this would avoid it", e.Value), true
		}
		if p, ok := cleanPath(t.Path); !ok || underPage(p, e.page) {
			return decide(Refused, "%s is excluded", e.Value), true
		}
	}
	return Decision{}, false
}

// Mentions reports whether text names something excluded: an address in any
// spelling, a range that holds one, or a name. It is a last check for commands
// Rogue cannot fully read, so it may only ever refuse.
func (c Context) Mentions(word string) (string, bool) {
	if h, err := ParseHost(word); err == nil {
		for _, e := range c.Entries {
			if e.Rule == Exclude && e.wholeSite() && e.matches(h) {
				return e.Value + " is excluded", true
			}
		}
	}
	var set Addrs
	if a, err := ParseAddr(word); err == nil {
		set = Single(a)
	} else if r, err := ParseCIDR(word); err == nil {
		set = r
	} else if p, err := ParsePattern(word); err == nil {
		set = p
	} else if lo, hi, ok := strings.Cut(word, "-"); ok {
		a, err1 := ParseAddr(lo)
		b, err2 := ParseAddr(hi)
		if err1 != nil || err2 != nil || a.BitLen() != b.BitLen() || b.Less(a) {
			return "", false
		}
		set = Range{a, b}
	} else {
		return "", false
	}
	d, bad := c.excluded(Target{Addrs: set})
	return d.Reason, bad
}
