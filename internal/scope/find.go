package scope

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Finder finds what is excluded in any text. It is for text that leaves this
// computer, so when in doubt it finds too much rather than too little. A range
// that only contains an exclusion is not one itself.
type Finder struct {
	ranges   []Range
	names    []string // exact
	suffixes []string // ".dev.acme.test"
	pages    []Entry
	included []Entry
}

// Finder prepares a search for everything the scope excludes.
func (c Context) Finder() *Finder {
	f := &Finder{}
	for _, x := range c.exclusions() {
		f.ranges = append(f.ranges, x.Range)
	}
	f.ranges = merge(f.ranges)
	for _, e := range c.Entries {
		switch {
		case e.Rule == Include:
			f.included = append(f.included, e)
		case !e.wholeSite():
			f.pages = append(f.pages, e)
		case e.Type == TypeWildcard:
			f.suffixes = append(f.suffixes, "."+e.host)
		case e.host != "":
			f.names = append(f.names, e.host)
		}
	}
	// A name that leads to an excluded machine names that machine.
	for name, l := range c.Lookups {
		if slices.ContainsFunc(l.Addrs, f.bad) && !f.isIncluded(name) && !slices.Contains(f.names, name) {
			f.names = append(f.names, name)
		}
	}
	return f
}

// Empty reports whether nothing is excluded.
func (f *Finder) Empty() bool {
	return len(f.ranges)+len(f.names)+len(f.suffixes)+len(f.pages) == 0
}

func (f *Finder) isIncluded(name string) bool {
	return slices.ContainsFunc(f.included, func(e Entry) bool { return e.matches(name) })
}

func (f *Finder) bad(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(f.ranges, func(r Range) bool { return r.Contains(a) })
}

var (
	findWords   = regexp.MustCompile(`[0-9A-Za-z._:*%-]+`)
	findQuads   = regexp.MustCompile(`(?:0[xX][0-9A-Fa-f]{1,2}|[0-9]{1,4})(?:\.(?:0[xX][0-9A-Fa-f]{1,2}|[0-9]{1,4})){3}`)
	findSize    = regexp.MustCompile(`^/[0-9]{1,3}\b`)
	findDashed  = regexp.MustCompile(`[0-9]{1,3}(?:-[0-9]{1,3}){3}`)
	findNumber  = regexp.MustCompile(`\b(?:0[xX][0-9A-Fa-f]{6,8}|[0-9]{8,10})\b`)
	findReverse = regexp.MustCompile(`(?i)([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.in-addr\.arpa`)
	findNibbles = regexp.MustCompile(`(?i)((?:[0-9a-f]\.){32})ip6\.arpa`)
	findPath    = regexp.MustCompile(`^(?::[0-9]{1,5})?(/[^\s"'<>\x60]*)`)
)

// Find returns where text names something excluded, in order and without
// overlaps.
func (f *Finder) Find(text string) [][2]int {
	if f.Empty() {
		return nil
	}
	var out [][2]int
	hit := func(from, to int) { out = append(out, [2]int{from, to}) }
	if len(f.ranges) > 0 {
		f.addresses(text, hit)
	}
	lower := lowerASCII(text)
	for _, n := range f.names {
		f.name(lower, n, hit)
	}
	for _, s := range f.suffixes {
		for at := range indexes(lower, s) {
			if from, to, ok := grow(lower, at, at+len(s)); ok && from < at {
				hit(from, to)
			}
		}
	}
	for _, e := range f.pages {
		f.page(text, lower, e, hit)
	}
	slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
	joined := out[:0]
	for _, s := range out {
		if n := len(joined); n > 0 && s[0] <= joined[n-1][1] {
			joined[n-1][1] = max(joined[n-1][1], s[1])
			continue
		}
		joined = append(joined, s)
	}
	return joined
}

func (f *Finder) addresses(text string, hit func(from, to int)) {
	for _, m := range findQuads.FindAllStringIndex(text, -1) {
		if m[1] < len(text) && digit(text[m[1]]) {
			continue
		}
		size := findSize.FindString(text[m[1]:])
		if r, err := ParseCIDR(text[m[0]:m[1]] + size); size != "" && err == nil && r.First != r.Last {
			// 10.0.0.0/24 is a range, which may hold an exclusion. 10.0.0.9/24 is
			// also the address of one machine.
			if a, err := ParseAddr(text[m[0]:m[1]]); r.Within(f.ranges) || err == nil && a != r.First && f.bad(a) {
				hit(m[0], m[1]+len(size))
			}
			continue
		}
		if f.quad(text[m[0]:m[1]]) {
			hit(m[0], m[1])
		}
	}
	for _, m := range findDashed.FindAllStringIndex(text, -1) { // ip-10-0-0-9
		if f.quad(strings.ReplaceAll(text[m[0]:m[1]], "-", ".")) {
			hit(m[0], m[1])
		}
	}
	for _, m := range findNumber.FindAllStringIndex(text, -1) {
		if a, err := ParseAddr(text[m[0]:m[1]]); err == nil && f.bad(a) {
			hit(m[0], m[1])
		}
	}
	for _, m := range findReverse.FindAllStringSubmatchIndex(text, -1) {
		if f.quad(text[m[8]:m[9]] + "." + text[m[6]:m[7]] + "." + text[m[4]:m[5]] + "." + text[m[2]:m[3]]) {
			hit(m[0], m[1])
		}
	}
	for _, m := range findNibbles.FindAllStringSubmatchIndex(text, -1) {
		n := strings.Split(strings.TrimSuffix(text[m[2]:m[3]], "."), ".")
		slices.Reverse(n)
		var b strings.Builder
		for i, x := range n {
			if i > 0 && i%4 == 0 {
				b.WriteByte(':')
			}
			b.WriteString(x)
		}
		if a, err := netip.ParseAddr(b.String()); err == nil && f.bad(a) {
			hit(m[0], m[1])
		}
	}
	for _, m := range findWords.FindAllStringIndex(text, -1) {
		word := text[m[0]:m[1]]
		if strings.Count(word, ":") < 2 {
			continue
		}
		// An IPv6 address may follow a label, or be followed by a port or a dot.
		for from := range len(word) {
			if from > 0 && !strings.ContainsRune(":.*-_%", rune(word[from-1])) {
				continue
			}
			for to := min(len(word), from+longestIPv6); to > from+1; to-- {
				if to < len(word) && hexByte(word[to]) && hexByte(word[to-1]) {
					continue // in the middle of a number
				}
				if a, err := netip.ParseAddr(word[from:to]); err == nil && a.Is6() && f.bad(a) {
					hit(m[0]+from, m[0]+to)
				}
			}
		}
	}
}

const longestIPv6 = len("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")

func hexByte(b byte) bool {
	return digit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// quad checks an address with four parts. Tools read a leading zero in two ways,
// so both count.
func (f *Finder) quad(s string) bool {
	a, err := ParseAddr(s)
	if !errors.Is(err, ErrAmbiguous) {
		return err == nil && f.bad(a)
	}
	for _, base := range []int{10, 8} {
		var b [4]byte
		good := true
		for i, p := range strings.Split(s, ".") {
			use := base
			if len(p) > 1 && p[0] != '0' {
				use = 10
			} else if strings.HasPrefix(strings.ToLower(p), "0x") {
				p, use = p[2:], 16
			}
			n, err := strconv.ParseUint(p, use, 8)
			b[i], good = byte(n), good && err == nil
		}
		if good && f.bad(netip.AddrFrom4(b)) {
			return true
		}
	}
	return false
}

// name finds one excluded name. A name under it is found too, unless the scope
// allows that one by itself.
func (f *Finder) name(lower, name string, hit func(from, to int)) {
	for at := range indexes(lower, name) {
		from, to, ok := grow(lower, at, at+len(name))
		if ok && (from == at || lower[at-1] == '.' && !f.isIncluded(lower[from:at+len(name)])) {
			hit(from, to)
		}
	}
}

func (f *Finder) page(text, lower string, e Entry, hit func(from, to int)) {
	host := e.host
	if host == "" {
		host = e.addrs.First.String()
	}
	until := 0 // where the last address ended
	hide := func(from, to int) {
		for to < len(text) && !strings.ContainsRune(" \t\r\n\"'<>`", rune(text[to])) {
			to++
		}
		hit(from, to)
		until = to
	}
	for at := range indexes(lower, host) {
		rest := text[at+len(host):]
		if at < until {
			continue
		}
		m := findPath.FindStringSubmatchIndex(rest[:min(len(rest), longestPath)])
		if m == nil {
			continue
		}
		if p, ok := cleanPath(rest[m[2]:m[3]]); !ok || underPage(p, e.page) {
			hide(at, at+len(host)+m[3])
		}
	}
	// Tools often print only the page.
	until = 0
	for at := range indexes(lower, e.page) {
		if at < until || at > 0 && (nameByte(lower[at-1]) || lower[at-1] == '/') {
			continue
		}
		if to := at + len(e.page); to == len(lower) || !nameByte(lower[to]) || lower[to] == '.' {
			hide(at, to)
		}
	}
}

const (
	longestPath = 2048
	longestName = 253
)

// grow widens a match to the left over the rest of a name. It is not a match if
// the name goes on, as in acme.testing.
func grow(lower string, from, to int) (int, int, bool) {
	if to < len(lower) && nameByte(lower[to]) && lower[to] != '.' {
		return 0, 0, false
	}
	for most := from - longestName; from > max(0, most) && nameByte(lower[from-1]); {
		from--
	}
	return from, to, true
}

func indexes(s, part string) func(func(int) bool) {
	return func(yield func(int) bool) {
		for at := 0; part != ""; {
			i := strings.Index(s[at:], part)
			if i < 0 || !yield(at+i) {
				return
			}
			at += i + 1
		}
	}
}

func nameByte(b byte) bool {
	return digit(b) || b >= 'a' && b <= 'z' || b == '-' || b == '.'
}

func digit(b byte) bool { return b >= '0' && b <= '9' }

// lowerASCII keeps every byte in its place, which strings.ToLower does not.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

var rangeWords = regexp.MustCompile(`[0-9A-Fa-f.:]+[/-][0-9A-Fa-f.:]+`)

// Mentions reports whether a text names a target, or a range that holds a part
// of it. It is for text that no scanner could read, such as a script inside a
// command, so it finds too much rather than too little.
func Mentions(text, target string) bool {
	r, ok := Bounds(target)
	if !ok {
		return target != "" && len((&Finder{names: []string{strings.ToLower(target)}}).Find(text)) > 0
	}
	if len((&Finder{ranges: []Range{r}}).Find(text)) > 0 {
		return true
	}
	return slices.ContainsFunc(rangeWords.FindAllString(text, -1), func(w string) bool {
		other, ok := Bounds(w)
		return ok && other.Overlaps(r)
	})
}
