package cmdscan

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

// Host is a machine or website the case knows, with the addresses it is known to
// have.
type Host struct {
	Name  string // a name or an address
	Addrs []netip.Addr
}

var (
	quadWord = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
	sixWord  = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*`)
	nameWord = regexp.MustCompile(`[a-z0-9_-]+(?:\.[a-z0-9_-]+)*`)
	siteWord = regexp.MustCompile(`(?:://|@)([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)`)
)

// Elsewhere returns the first name or address in a command that belongs to none
// of its targets, or nothing. What one machine says must not travel to another
// while nobody is watching. It finds common cases, not every way to write one.
func (r Result) Elsewhere(command string, known []Host) string {
	if len(r.Targets) == 0 {
		return ""
	}
	addrs := map[string][]netip.Addr{}
	for _, h := range known {
		addrs[strings.ToLower(h.Name)] = h.Addrs
	}
	sameAddr := func(a netip.Addr) bool {
		return slices.ContainsFunc(r.Targets, func(t Reached) bool {
			return t.Addrs != nil && t.Addrs.Overlaps(scope.Single(a)) || t.Host != "" && slices.Contains(addrs[t.Host], a)
		})
	}
	sameName := func(name string) bool {
		return slices.ContainsFunc(r.Targets, func(t Reached) bool {
			return t.Host == name || t.Addrs != nil && slices.ContainsFunc(addrs[name], func(a netip.Addr) bool { return t.Addrs.Overlaps(scope.Single(a)) })
		})
	}
	command = strings.Join(slices.DeleteFunc(strings.Fields(command), func(w string) bool {
		return slices.Contains(r.LeftOut, w) // the tool stays away from these
	}), " ")
	texts := []string{command, strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(command)}
	for range 2 {
		if plain, err := url.PathUnescape(texts[len(texts)-1]); err == nil {
			texts = append(texts, plain)
		}
	}
	for _, text := range texts {
		for _, re := range []*regexp.Regexp{quadWord, sixWord} {
			for _, w := range re.FindAllString(text, -1) {
				if a, err := scope.ParseAddr(w); err == nil && !sameAddr(a) {
					return w
				}
			}
		}
		lower := strings.ToLower(text)
		for _, m := range siteWord.FindAllStringSubmatch(lower, -1) {
			if _, err := scope.ParseAddr(m[1]); err != nil && !sameName(m[1]) && strings.Contains(m[1], ".") {
				return m[1]
			}
		}
		words := nameWord.FindAllString(lower, -1)
		for _, h := range known {
			name := strings.ToLower(h.Name)
			if a, err := scope.ParseAddr(name); err == nil {
				if !sameAddr(a) && scope.Mentions(text, name) {
					return name
				}
				continue
			}
			for _, w := range words {
				if (w == name || strings.HasSuffix(w, "."+name)) && !sameName(w) {
					return w
				}
			}
		}
	}
	return ""
}
