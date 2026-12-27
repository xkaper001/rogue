// Package alias replaces the names of machines and domains with aliases such as
// HOST-1, for the AI and for exports. It is not a guarantee: a name that is
// spelled in a way nobody expects stays.
package alias

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

const failed = "[excluded]"

// Names knows the aliases of one workspace.
type Names struct {
	c       *casefile.Case
	roots   []string // the domains that aliases are for. nil when they are off
	aliases map[string]string
	real    map[string]string
	err     error
}

// New reads the aliases that exist. If on is false, it only puts real names back.
func New(ctx context.Context, c *casefile.Case, known scope.Context, on bool) (*Names, error) {
	n := &Names{c: c, aliases: map[string]string{}}
	var err error
	// Old messages may hold aliases even if they are off now.
	if n.real, err = c.Aliases(ctx); err != nil {
		return nil, err
	}
	for alias, value := range n.real {
		n.aliases[value] = alias
	}
	if !on {
		return n, nil
	}
	n.roots = []string{}
	add := func(name string) {
		if name, err := scope.ParseHost(name); err == nil && !slices.Contains(n.roots, name) {
			n.roots = append(n.roots, name)
		}
	}
	for _, e := range known.Entries {
		if e.Type == scope.TypeWildcard {
			add(strings.TrimPrefix(e.Value, "*."))
		}
		add(e.Host())
	}
	assets, err := c.Assets(ctx)
	for _, a := range assets {
		if a.Kind == casefile.DomainAsset {
			add(a.Value)
		}
	}
	slices.SortFunc(n.roots, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return n, err
}

// Err is the first problem with writing down an alias. After one, nothing may be
// sent.
func (n *Names) Err() error { return n.err }

// Replace puts an alias in place of every name in a text.
func (n *Names) Replace(ctx context.Context, text string) string {
	if n.roots == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, x := range scope.Names(text, n.roots) {
		a, ok := n.aliases[x.Value]
		if !ok {
			kind := "DOMAIN"
			if x.Address {
				kind = "HOST"
			}
			var err error
			if a, err = n.c.Alias(ctx, kind, x.Value); err != nil {
				n.err = cmp.Or(n.err, err)
				a = failed
			}
			n.aliases[x.Value], n.real[a] = a, x.Value
		}
		b.WriteString(text[last:x.From] + a)
		last = x.To
	}
	return b.String() + text[last:]
}

// Real puts the real names back, for the operator's screen and for what runs.
func (n *Names) Real(text string) string { return Real(text, n.real) }

var written = regexp.MustCompile(`\b(?:HOST|DOMAIN)-[0-9]+\b`)

// Real turns aliases back into what they stand for.
func Real(text string, names map[string]string) string {
	if len(names) == 0 {
		return text
	}
	return written.ReplaceAllStringFunc(text, func(a string) string { return cmp.Or(names[a], a) })
}
