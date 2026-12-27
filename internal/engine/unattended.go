package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/scope"
)

// CanWorkAlone says why no agent may work without the operator just now, or nil.
// Autonomous needs the gateway, and the VPN and connection if there are any.
func (e *Engine) CanWorkAlone() error {
	if on, why := e.Gateway(); !on {
		return fmt.Errorf("the network gateway is not on (%s), and Autonomous mode never works without it", why)
	}
	if err := e.Connection(); err != nil {
		return fmt.Errorf("the connection to %s was lost: %w", e.toolsHost(), err)
	}
	if e.vpnHolds() {
		return errors.New("the VPN is not connected")
	}
	return nil
}

// alone adds what decides about a step that nobody watches, and returns how much
// time its job has left.
func (e *Engine) alone(ctx context.Context, ask Ask, r *action.Request, known []cmdscan.Host, scanned cmdscan.Result) (time.Duration, error) {
	b, left, err := e.c.BriefInForce(ctx, ask.Job)
	if err != nil {
		if errors.Is(err, casefile.ErrNoBrief) || errors.Is(err, casefile.ErrScopeMoved) {
			r.Stuck, err = err, nil
		}
		return 0, err
	}
	if r.Stuck = e.CanWorkAlone(); r.Stuck == nil && left <= 0 {
		r.Stuck = errors.New("the time of the brief is used up")
	}
	r.Brief = &action.Brief{Commands: b.Commands, Passwords: b.Passwords && b.MayLock, Exploits: b.Exploits}
	for _, k := range b.Kinds {
		r.Brief.Kinds = append(r.Brief.Kinds, action.Kind(k))
	}
	if ask.Kind != action.Command {
		return left, nil
	}
	if r.Elsewhere = scanned.Elsewhere(ask.Command, known); r.Elsewhere == "" {
		r.Elsewhere, err = e.evidenceElsewhere(ctx, ask.Command, r.Targets)
	}
	return left, err
}

// known lists every machine and website the case has heard of.
func (e *Engine) known(ctx context.Context, sc scope.Context) ([]cmdscan.Host, error) {
	assets, err := e.c.Assets(ctx)
	if err != nil {
		return nil, err
	}
	var out []cmdscan.Host
	add := func(name string) {
		if name != "" && !slices.ContainsFunc(out, func(h cmdscan.Host) bool { return h.Name == name }) {
			out = append(out, cmdscan.Host{Name: name, Addrs: sc.Lookups[name].Addrs})
		}
	}
	for _, x := range sc.Entries {
		switch x.Type {
		case scope.TypeIP, scope.TypeDomain, scope.TypeWildcard:
			add(strings.TrimPrefix(x.Value, "*."))
		case scope.TypeApp:
			if u, err := url.Parse(x.Value); err == nil {
				add(u.Hostname())
			}
		}
	}
	for name := range sc.Lookups {
		add(name)
	}
	for _, a := range assets {
		if a.Kind == casefile.HostAsset || a.Kind == casefile.DomainAsset {
			add(strings.ToLower(a.Value))
		}
	}
	return out, nil
}

var (
	evidenceID = regexp.MustCompile(`(?i)\bE-0*([0-9]{1,15})\b`)
	longWord   = regexp.MustCompile(`[A-Za-z0-9+_-]{16,}`)
	hasLetter  = regexp.MustCompile(`[A-Za-z]`)
	hasDigit   = regexp.MustCompile(`[0-9]`)
)

// evidenceElsewhere looks for something in a command that only the evidence of
// another machine holds, such as a token.
func (e *Engine) evidenceElsewhere(ctx context.Context, command string, targets []scope.Target) (string, error) {
	if len(targets) == 0 {
		return "", nil
	}
	var words []string
	for _, w := range longWord.FindAllString(command, -1) {
		if hasLetter.MatchString(w) && hasDigit.MatchString(w) {
			words = append(words, w)
		}
	}
	ids := evidenceID.FindAllString(command, -1)
	if len(words)+len(ids) == 0 {
		return "", nil
	}
	list, err := e.c.EvidenceList(ctx)
	if err != nil {
		return "", err
	}
	own, other := map[string]bool{}, map[string]bool{}
	for _, l := range list {
		if l.Action == 0 || !l.DeletedAt.IsZero() {
			continue
		}
		a, err := e.c.Action(ctx, l.Action)
		if err != nil {
			return "", err
		}
		found := other
		if sameMachines(a.Targets, targets) {
			found = own
		}
		for _, id := range ids {
			if strings.EqualFold(id, l.ID()) {
				found[id] = true
			}
		}
		if len(words) == 0 {
			continue
		}
		text, err := e.start(ctx, l.Number)
		if err != nil {
			return "", err
		}
		for _, w := range words {
			if strings.Contains(text, w) {
				found[w] = true
			}
		}
	}
	for _, id := range ids {
		if other[id] && !own[id] {
			return id, nil
		}
	}
	for _, w := range words {
		if other[w] && !own[w] {
			return "a long word from the evidence", nil // it may be secret, so do not repeat it
		}
	}
	return "", nil
}

// start is the beginning of saved evidence.
func (e *Engine) start(ctx context.Context, number int64) (string, error) {
	f, err := evidence.Open(ctx, e.c, number)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxShown))
	return string(b), err
}

// sameMachines reports whether each target was also a target of what made the
// evidence.
func sameMachines(made []casefile.ActionTarget, targets []scope.Target) bool {
	return !slices.ContainsFunc(targets, func(t scope.Target) bool {
		return !slices.ContainsFunc(made, func(m casefile.ActionTarget) bool {
			if t.Host != "" && (m.Target == t.Host || scope.Mentions(m.Target, t.Host)) {
				return true
			}
			r, ok := scope.Bounds(m.Target)
			return t.Addrs != nil && (ok && t.Addrs.Overlaps(r) || !ok && scope.Mentions(m.Target, t.Addrs.String()))
		})
	})
}
