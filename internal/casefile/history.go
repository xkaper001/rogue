package casefile

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Entry is one line of the log.
type Entry struct {
	ID      int64
	At      time.Time
	Actor   string
	Event   string
	Details map[string]any
}

// Text is a detail as words, or "" if the entry has none.
func (e Entry) Text(name string) string {
	s, _ := e.Details[name].(string)
	return s
}

// Number is a detail as a number, or 0.
func (e Entry) Number(name string) int64 {
	n, _ := e.Details[name].(json.Number)
	i, _ := n.Int64()
	return i
}

// steps are entries that say nothing by themselves: how an action or a goal got
// from one state to the next, and what Rogue wrote down for its own use.
var steps = []string{
	"facts_recorded", "tool_used", "decline_cleared", "chat_shared", "blocked",
	"action_proposed", "action_waiting_approval", "action_queued", "action_held", "action_running",
	"goal_running", "goal_paused", "goal_limits", "goal_interrupted", "goal_draft", "plan_changed",
	"step_added", "old_steps_skipped", "step_waiting", "step_running", "step_needs_you", "step_done", "step_failed", "step_skipped", "step_interrupted",
}

// History lists what happened, newest first, without the steps in between.
func (c *Case) History(ctx context.Context, most int) ([]Entry, error) {
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(steps)), ", ")
	var args []any
	for _, s := range steps {
		args = append(args, s)
	}
	return query(ctx, c, "SELECT id, at, actor, event, details FROM log WHERE event NOT IN ("+marks+") ORDER BY id DESC LIMIT ?", append(args, most),
		func(scan func(...any) error, e *Entry) error {
			var details string
			var at int64
			if err := scan(&e.ID, &at, &e.Actor, &e.Event, &details); err != nil {
				return err
			}
			e.At = when(at)
			d := json.NewDecoder(strings.NewReader(details))
			d.UseNumber()
			return d.Decode(&e.Details)
		})
}

// NoteTexts holds the words of every note whose content was not deleted, by the
// number of its evidence. Known credentials are hidden in them.
func (c *Case) NoteTexts(ctx context.Context) (map[string]string, error) {
	type row struct{ id, text string }
	rows, err := query(ctx, c, `SELECT s.record, s.text FROM search s JOIN evidence e ON s.record = printf('E-%03d', e.number)
		WHERE s.kind = 'evidence' AND e.kind = 'note' AND e.deleted_at IS NULL`, nil,
		func(scan func(...any) error, r *row) error { return scan(&r.id, &r.text) })
	out := map[string]string{}
	for _, r := range rows {
		out[r.id] = r.text
	}
	return out, err
}

// Decided lists the addresses a person allowed or excluded, by the number of the
// question.
func (c *Case) Decided(ctx context.Context) (map[int64]Association, error) {
	list, err := query(ctx, c, `SELECT x.id, d.value, h.value FROM associations x JOIN assets d ON d.id = x.domain
		JOIN assets h ON h.id = x.address WHERE x.state <> 'pending'`, nil,
		func(scan func(...any) error, a *Association) error { return scan(&a.ID, &a.Name, &a.Address) })
	out := map[int64]Association{}
	for _, a := range list {
		out[a.ID] = a
	}
	return out, err
}

// Scan is one look at the ports of one host.
type Scan struct {
	Host     string
	SeenAt   time.Time
	Evidence string
	Kind     string
	Partial  bool // it was cut off, so it saw less than it was asked to
	Seen     []Service
	number   int64
	protocol string // for a scan that saw nothing: the protocol it looked at
}

// Scans lists every look at the ports of a host, oldest first. One result about
// several hosts is several of them. The time is when the ports were seen, so an
// old scan that was imported today is in its place.
func (c *Case) Scans(ctx context.Context) ([]Scan, error) {
	type row struct {
		Service
		number int64
		kind   string
		cut    bool
	}
	rows, err := query(ctx, c, `SELECT a.value, s.port, s.protocol, o.state, o.product, o.version, o.seen_at, e.number, coalesce(x.kind, e.kind), e.incomplete
		FROM service_observations o JOIN services s ON s.id = o.service JOIN assets a ON a.id = s.asset JOIN evidence e ON e.id = o.evidence
		LEFT JOIN actions x ON x.id = e.action WHERE o.basis = 'observed' ORDER BY o.seen_at, e.number, a.value, s.protocol, s.port, o.id`, nil,
		func(scan func(...any) error, r *row) error {
			var at int64
			err := scan(&r.Host, &r.Port, &r.Protocol, &r.State, &r.Product, &r.Version, &at, &r.number, &r.kind, &r.cut)
			r.SeenAt, r.Evidence = when(at), evidenceID(r.number)
			return err
		})
	if err != nil {
		return nil, err
	}
	var out []Scan
	at := map[string]int{}
	for _, r := range rows {
		key := r.Evidence + " " + r.Host
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			out = append(out, Scan{Host: r.Host, SeenAt: r.SeenAt, Evidence: r.Evidence, Kind: r.kind, Partial: r.cut, number: r.number})
		}
		out[i].Seen = append(out[i].Seen, r.Service)
	}
	empty, err := c.emptyScans(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range empty {
		if _, ok := at[s.Evidence+" "+s.Host]; !ok {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b Scan) int {
		if d := a.SeenAt.Compare(b.SeenAt); d != 0 {
			return d
		}
		return int(a.number - b.number)
	})
	return out, nil
}

// emptyScans finds the scans of one host that finished. They count also when
// they saw no port at all.
func (c *Case) emptyScans(ctx context.Context) ([]Scan, error) {
	return query(ctx, c, `SELECT h.value, e.created_at, e.number, a.kind FROM actions a JOIN evidence e ON e.action = a.id
		JOIN assets h ON h.kind = 'host' AND h.value = json_extract(a.fields, '$.target')
		WHERE a.kind IN ('service_scan', 'full_port_scan', 'udp_scan') AND a.state = 'done' AND NOT e.incomplete AND e.deleted_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM blocked_connections b WHERE b.action = a.id)`, nil,
		func(scan func(...any) error, s *Scan) error {
			var at int64
			err := scan(&s.Host, &at, &s.number, &s.Kind)
			s.SeenAt, s.Evidence, s.protocol = when(at), evidenceID(s.number), "tcp"
			if s.Kind == "udp_scan" {
				s.protocol = "udp"
			}
			return err
		})
}

// Looked reports whether the scan reached anything. The firewall may have
// blocked all of it.
func (s Scan) Looked() bool {
	return len(s.Seen) == 0 || slices.ContainsFunc(s.Seen, func(x Service) bool { return x.State != PortNotTested })
}

func (s Scan) looksAt(protocol string) bool {
	return s.protocol == protocol || slices.ContainsFunc(s.Seen, func(x Service) bool { return x.Protocol == protocol })
}

func (s Scan) protocols() []string {
	out := []string{}
	if s.protocol != "" {
		out = append(out, s.protocol)
	}
	for _, x := range s.Seen {
		if !slices.Contains(out, x.Protocol) {
			out = append(out, x.Protocol)
		}
	}
	return out
}

// Earlier lists the scans that a scan can be compared with, newest first: those
// that looked at the same host and at the same protocol before it.
func Earlier(all []Scan, s Scan) []Scan {
	var out []Scan
	for _, o := range all {
		if o.Host == s.Host && o.number != s.number && before(o, s) && slices.ContainsFunc(s.protocols(), o.looksAt) {
			out = append(out, o)
		}
	}
	slices.Reverse(out)
	return out
}

func before(a, b Scan) bool {
	if a.SeenAt.Equal(b.SeenAt) {
		return a.number < b.number
	}
	return a.SeenAt.Before(b.SeenAt)
}

// How a port differs between two scans.
const (
	New       = "new"
	Different = "different"
	Missing   = "not_seen"
	NotTested = "not_tested"
	Same      = "same"
)

// PortChange is one port in two scans.
type PortChange struct {
	What          string
	Before, After Service // empty if that scan says nothing about the port
}

// Port is the port that the change is about.
func (p PortChange) Port() Service {
	if p.After.Port == 0 && p.After.Protocol == "" {
		return p.Before
	}
	return p.After
}

// Compare says what two scans of one host saw differently. That a scan does not
// name a port never means that the port is closed: it may not have looked. What
// the firewall blocked says nothing about a port either.
func Compare(earlier, later Scan) []PortChange {
	type key struct {
		port     int
		protocol string
	}
	index := func(s Scan) map[key]Service {
		out := map[key]Service{}
		for _, x := range s.Seen {
			out[key{x.Port, x.Protocol}] = x
		}
		return out
	}
	was, is := index(earlier), index(later)
	answers := func(s PortState) bool { return s == PortOpen || s == PortOpenFiltered }
	var out []PortChange
	for k, b := range is {
		a, known := was[k]
		if known && a.State == PortNotTested {
			known, a = false, Service{}
		}
		switch {
		case b.State == PortNotTested:
			if known && answers(a.State) {
				out = append(out, PortChange{NotTested, a, b})
			}
		case !known:
			if answers(b.State) {
				out = append(out, PortChange{New, a, b})
			}
		case a.State != b.State || a.Product != b.Product || a.Version != b.Version:
			out = append(out, PortChange{Different, a, b})
		case answers(b.State):
			out = append(out, PortChange{Same, a, b})
		}
	}
	for k, a := range was {
		if _, ok := is[k]; !ok && answers(a.State) {
			out = append(out, PortChange{What: Missing, Before: a})
		}
	}
	order := []string{New, Different, Missing, NotTested, Same}
	slices.SortFunc(out, func(x, y PortChange) int {
		if d := slices.Index(order, x.What) - slices.Index(order, y.What); d != 0 {
			return d
		}
		p, q := x.Port(), y.Port()
		if p.Port != q.Port {
			return p.Port - q.Port
		}
		return strings.Compare(p.Protocol, q.Protocol)
	})
	return out
}

// Changed reports whether anything but the same is among these.
func Changed(list []PortChange) bool {
	return slices.ContainsFunc(list, func(p PortChange) bool { return p.What != Same })
}
