package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

// Scope is the scope as the editor shows it.
type Scope struct {
	Version    int64
	Permission string
	Lab        bool // it is an own lab or a training platform
	Reference  string
	When       string
	Entries    []ScopeEntry
	Pending    []Pending
	History    []ScopeVersion // newest first
}

// ScopeEntry is one line of the scope.
type ScopeEntry struct {
	Value, Covers string
	Excluded      bool
	Name, Whole   bool // it is a name, and the whole server may be tested
	Confirmed     []string
	Added         time.Time
}

// Pending is an address that a name led to.
type Pending struct {
	ID                      int64
	Address, Name, Evidence string
	SeenAt                  time.Time
	Machine                 bool // allowing it allows the whole machine
}

// ScopeVersion is one saved version and what it changed.
type ScopeVersion struct {
	Number  int64
	At      time.Time
	By      string
	Changes []string
}

func (w *Workspace) scopeView(ctx context.Context) (Scope, error) {
	all, err := w.e.Case().Scopes(ctx)
	if err != nil || len(all) == 0 {
		return Scope{}, err
	}
	now := all[0]
	out := Scope{Version: now.Number, Reference: now.Reference, When: WhenText(now.Terms), Lab: isLab(now)}
	for _, p := range Permissions {
		if p.Value == string(now.Terms.Permission) {
			out.Permission = p.Label
		}
	}
	for _, e := range now.Entries {
		v := ScopeEntry{Value: e.Value, Covers: Covers(e), Excluded: e.Rule == scope.Exclude, Name: e.Host() != "", Whole: e.Covers == scope.WholeServer}
		for _, a := range e.Confirmed {
			v.Confirmed = append(v.Confirmed, a.String())
		}
		for _, r := range all { // newest first, back to where it is missing
			if !slices.ContainsFunc(r.Entries, func(o scope.Entry) bool { return o.Value == e.Value && o.Rule == e.Rule }) {
				break
			}
			v.Added = r.CreatedAt
		}
		out.Entries = append(out.Entries, v)
	}
	pending, err := w.e.Case().Pending(ctx)
	if err != nil {
		return out, err
	}
	sc := scope.Context{Entries: now.Entries}
	for _, p := range pending {
		if _, hit := sc.Mentions(p.Address); hit || stateOf(sc, p.Address) == InScope {
			continue // the scope already answers this
		}
		v := Pending{ID: p.ID, Address: p.Address, Name: p.Name, Evidence: p.Evidence, SeenAt: p.SeenAt}
		if addr, err := scope.ParseAddr(p.Address); err == nil {
			_, v.Machine, _ = allowAddress(now.Entries, p.Name, addr)
		}
		out.Pending = append(out.Pending, v)
	}
	for i, r := range all {
		var before casefile.Revision
		if i+1 < len(all) {
			before = all[i+1]
		}
		out.History = append(out.History, ScopeVersion{r.Number, r.CreatedAt, who(r.CreatedBy), scopeChanges(before, r)})
	}
	return out, nil
}

func scopeChanges(before, after casefile.Revision) []string {
	var out []string
	line := func(e scope.Entry) string {
		if e.Rule == scope.Exclude {
			return e.Value + " (never touch)"
		}
		return e.Value
	}
	find := func(list []scope.Entry, e scope.Entry) (scope.Entry, bool) {
		i := slices.IndexFunc(list, func(o scope.Entry) bool { return o.Value == e.Value && o.Rule == e.Rule })
		if i < 0 {
			return scope.Entry{}, false
		}
		return list[i], true
	}
	for _, e := range after.Entries {
		old, ok := find(before.Entries, e)
		switch {
		case !ok:
			out = append(out, "added "+line(e))
		case Covers(old) != Covers(e):
			out = append(out, line(e)+": now "+Covers(e))
		case !slices.Equal(old.Confirmed, e.Confirmed):
			out = append(out, line(e)+": addresses confirmed")
		}
	}
	for _, e := range before.Entries {
		if _, ok := find(after.Entries, e); !ok {
			out = append(out, "removed "+line(e))
		}
	}
	if before.Number != 0 && WhenText(before.Terms) != WhenText(after.Terms) {
		out = append(out, "testing times: "+WhenText(after.Terms))
	}
	if before.Number != 0 && before.Terms.Permission != after.Terms.Permission {
		out = append(out, "permission changed")
	}
	if len(out) == 0 {
		out = []string{"no change"}
	}
	return out
}

// changeScope saves a new version, and says how many actions that stopped.
func (w *Workspace) changeScope(ctx context.Context, change func(*casefile.Revision) error) (stopped int, err error) {
	r, err := w.e.Case().CurrentScope(ctx)
	if err != nil {
		return 0, err
	}
	r.Entries = slices.Clone(r.Entries)
	if err := change(&r); err != nil {
		return 0, err
	}
	_, ids, err := w.e.SaveScope(ctx, r)
	if err != nil {
		return len(ids), err
	}
	return len(ids), w.agent.ScopeChanged(ctx)
}

// AddToScope adds an entry. Text that starts with ! is excluded.
func (w *Workspace) AddToScope(ctx context.Context, text string) (added string, stopped int, err error) {
	text = strings.TrimSpace(text)
	rest, exclude := strings.CutPrefix(text, "!")
	e, err := ParseRule(rest, exclude)
	if err != nil {
		return "", 0, err
	}
	stopped, err = w.changeScope(ctx, func(r *casefile.Revision) error {
		if slices.ContainsFunc(r.Entries, func(o scope.Entry) bool { return o.Value == e.Value && o.Rule == e.Rule }) {
			return fmt.Errorf("%s is already there", e.Value)
		}
		r.Entries = append(r.Entries, e)
		return nil
	})
	return e.Value, stopped, err
}

func (w *Workspace) entry(r *casefile.Revision, value string, excluded bool) (int, error) {
	i := slices.IndexFunc(r.Entries, func(o scope.Entry) bool { return o.Value == value && (o.Rule == scope.Exclude) == excluded })
	if i < 0 {
		return 0, errors.New("this is no longer in the scope")
	}
	return i, nil
}

// RemoveFromScope removes an entry.
func (w *Workspace) RemoveFromScope(ctx context.Context, e ScopeEntry) (stopped int, err error) {
	return w.changeScope(ctx, func(r *casefile.Revision) error {
		i, err := w.entry(r, e.Value, e.Excluded)
		if err == nil {
			r.Entries = slices.Delete(r.Entries, i, i+1)
		}
		return err
	})
}

// SetCovers says whether a name stands for its website or the whole server.
func (w *Workspace) SetCovers(ctx context.Context, value string, whole bool) (stopped int, err error) {
	return w.changeScope(ctx, func(r *casefile.Revision) error {
		i, err := w.entry(r, value, false)
		if err != nil {
			return err
		}
		if whole && r.Entries[i].Type != scope.TypeDomain {
			return errors.New("add the single name first, because this covers only websites")
		}
		r.Entries[i].Covers = scope.WebsiteOnly
		if whole {
			r.Entries[i].Covers = scope.WholeServer
		}
		return nil
	})
}

// LookUp finds the addresses of a name, for the operator to confirm. This asks
// a name server and never contacts the target.
func (w *Workspace) LookUp(ctx context.Context, name string) (addresses []string, alias string, err error) {
	l, err := w.e.Lookup(ctx, name)
	for _, a := range l.Addrs {
		addresses = append(addresses, a.String())
	}
	return addresses, l.Alias, err
}

// ConfirmAddresses saves which addresses a name may lead to.
func (w *Workspace) ConfirmAddresses(ctx context.Context, name string, addresses []string) (stopped int, err error) {
	return w.changeScope(ctx, func(r *casefile.Revision) error {
		i, err := w.entry(r, name, false)
		if err != nil {
			return err
		}
		r.Entries[i].Confirmed = nil
		for _, s := range addresses {
			a, err := scope.ParseAddr(s)
			if err != nil {
				return err
			}
			r.Entries[i].Confirmed = append(r.Entries[i].Confirmed, a)
		}
		return nil
	})
}

// allowAddress adds an address that a name led to. It covers no more than the
// name does, if that is enough. A private address never is, so then the address
// itself is added, which allows the whole machine.
func allowAddress(entries []scope.Entry, name string, addr netip.Addr) (out []scope.Entry, machine bool, err error) {
	out = slices.Clone(entries)
	web := func() bool {
		sc := scope.Context{Entries: out, Lookups: map[string]scope.Lookup{name: {Addrs: []netip.Addr{addr}}}}
		for _, e := range out {
			if e.Rule == scope.Include && e.Host() != "" && e.Matches(name) {
				ports := e.WebPorts
				if len(ports) == 0 {
					ports = []uint16{80, 443}
				}
				return sc.Check(scope.Target{Host: name, Web: true, Ports: ports[:1], Path: "/", AvoidsPages: true}).Verdict == scope.InScope
			}
		}
		return false
	}
	single := slices.IndexFunc(out, func(e scope.Entry) bool {
		return e.Rule == scope.Include && e.Host() != "" && e.Type != scope.TypeWildcard && e.Matches(name)
	})
	covered := slices.ContainsFunc(out, func(e scope.Entry) bool { return e.Rule == scope.Include && e.Host() != "" && e.Matches(name) })
	if single < 0 && covered { // only a wildcard, so the name gets its own line
		e, err := ParseRule(name, false)
		if err != nil {
			return nil, false, err
		}
		single, out = len(out), append(out, e)
	}
	if single >= 0 {
		if !slices.Contains(out[single].Confirmed, addr) {
			out[single].Confirmed = append(slices.Clone(out[single].Confirmed), addr)
		}
		if web() {
			return out, false, nil
		}
	}
	alone, err := scope.ParseEntry(addr.String())
	alone.Rule = scope.Include
	return append(slices.Clone(entries), alone), true, err
}

// Settle decides about an address that a name led to.
func (w *Workspace) Settle(ctx context.Context, p Pending, allow bool) (stopped int, err error) {
	addr, err := scope.ParseAddr(p.Address)
	if err != nil {
		return 0, err
	}
	stopped, err = w.changeScope(ctx, func(r *casefile.Revision) error {
		if allow {
			r.Entries, _, err = allowAddress(r.Entries, p.Name, addr)
			return err
		}
		e, err := scope.ParseEntry(p.Address)
		e.Rule = scope.Exclude
		r.Entries = append(r.Entries, e)
		return err
	})
	if err != nil {
		return stopped, err
	}
	return stopped, w.e.Case().Settle(ctx, operator, p.ID, allow)
}
