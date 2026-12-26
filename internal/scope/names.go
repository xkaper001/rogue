package scope

import (
	"net/netip"
	"slices"
	"strings"
)

// Named is a place in a text that names a machine or a domain.
type Named struct {
	From, To int
	Value    string // tidied
	Address  bool
}

// Names finds the addresses in a text, and the names that are one of roots or
// under one. Addresses that say nothing about anybody stay out of it.
func Names(text string, roots []string) []Named {
	var out []Named
	address := func(from, to int) {
		a, err := ParseAddr(text[from:to])
		if err != nil || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.Is4() && a.As4()[0] == 255 {
			return
		}
		out = append(out, Named{from, to, a.String(), true})
	}
	for _, m := range findQuads.FindAllStringIndex(text, -1) {
		if m[1] == len(text) || !digit(text[m[1]]) {
			address(m[0], m[1])
		}
	}
	for _, m := range findWords.FindAllStringIndex(text, -1) {
		if word := strings.TrimRight(text[m[0]:m[1]], ".-_*%"); strings.Count(word, ":") >= 2 {
			if _, err := netip.ParseAddr(word); err == nil {
				address(m[0], m[0]+len(word))
			}
		}
	}
	lower := lowerASCII(text)
	for _, root := range roots {
		for at := range indexes(lower, root) {
			from, to, ok := grow(lower, at, at+len(root))
			if ok && (from == at || lower[at-1] == '.') {
				from += len(lower[from:to]) - len(strings.TrimLeft(lower[from:to], ".-"))
				out = append(out, Named{from, to, lower[from:to], false})
			}
		}
	}
	// The longest wins where two overlap, so app.acme.test comes before acme.test.
	slices.SortStableFunc(out, func(a, b Named) int {
		if a.From != b.From {
			return a.From - b.From
		}
		return b.To - a.To
	})
	kept := out[:0]
	for _, n := range out {
		if len(kept) == 0 || n.From >= kept[len(kept)-1].To {
			kept = append(kept, n)
		}
	}
	return kept
}
