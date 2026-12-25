package casefile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// ErrNoScope means nobody has said yet what may be tested.
var ErrNoScope = errors.New("this workspace has no scope yet")

// Revision is one saved version of the scope. It never changes once saved.
type Revision struct {
	Number    int64
	CreatedAt time.Time
	CreatedBy string
	Reference string // the client's own reference
	Terms     scope.Terms
	Entries   []scope.Entry
}

// SaveScope adds a revision and returns its number.
func (c *Case) SaveScope(ctx context.Context, actor string, r Revision) (number int64, err error) {
	switch r.Terms.Permission {
	case scope.OwnLab, scope.Training, scope.Client, scope.NoPermission:
	default:
		return 0, errors.New("say who gave permission first")
	}
	var days, start, end, zone, expires any
	if h := r.Terms.Hours; h != nil {
		if err := h.Check(); err != nil {
			return 0, err
		}
		days, start, end, zone = int(h.Days), int(h.Start/time.Second), int(h.End/time.Second), h.Location.String()
	}
	if !r.Terms.Expires.IsZero() {
		expires = r.Terms.Expires.UnixMilli()
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		if err := tx.tx.QueryRowContext(ctx, "SELECT coalesce(max(number), 0) + 1 FROM scope_revisions").Scan(&number); err != nil {
			return err
		}
		id, err := tx.insert(`INSERT INTO scope_revisions (number, created_at, created_by, permission, client_reference,
			expires_at, hours_days, hours_start, hours_end, hours_zone) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			number, tx.now.UnixMilli(), actor, r.Terms.Permission, r.Reference, expires, days, start, end, zone)
		if err != nil {
			return err
		}
		for _, e := range r.Entries {
			if err := tx.saveEntry(id, e); err != nil {
				return fmt.Errorf("saving %s: %w", e.Value, err)
			}
		}
		return tx.Log(actor, "scope_saved", map[string]any{"revision": number, "entries": len(r.Entries)})
	})
	return number, err
}

func (t *Tx) saveEntry(revision int64, e scope.Entry) error {
	// Read it again, so that nothing is saved that could not be read back.
	parsed, err := scope.ParseEntry(e.Value)
	if err != nil {
		return err
	}
	if parsed.Type != e.Type || parsed.Value != e.Value {
		return errors.New("the entry does not match its text")
	}
	var target int64
	err = t.tx.QueryRowContext(t.ctx, "SELECT id FROM targets WHERE type = ? AND value = ?", e.Type, e.Value).Scan(&target)
	if errors.Is(err, sql.ErrNoRows) {
		var n int64
		if n, err = t.Next("T"); err != nil {
			return err
		}
		var first, last any
		if r, ok := parsed.Range(); ok {
			first, last = r.First.String(), r.Last.String()
		}
		target, err = t.insert("INSERT INTO targets (number, type, value, first_address, last_address) VALUES (?, ?, ?, ?, ?)",
			n, e.Type, e.Value, first, last)
	}
	if err != nil {
		return err
	}
	var covers any
	if e.Covers != "" {
		covers = e.Covers
	}
	_, err = t.exec("INSERT INTO scope_entries (revision, target, rule, covers, web_ports, confirmed) VALUES (?, ?, ?, ?, ?, ?)",
		revision, target, e.Rule, covers, list(e.WebPorts), list(e.Confirmed))
	return err
}

func list[T any](v []T) string {
	if len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v) // ports and addresses always encode
	return string(b)
}

// CurrentScope returns the newest revision.
func (c *Case) CurrentScope(ctx context.Context) (Revision, error) {
	return c.scope(ctx, sql.NullInt64{})
}

// scope returns one revision, or the newest if there is no number.
func (c *Case) scope(ctx context.Context, wanted sql.NullInt64) (Revision, error) {
	var r Revision
	var id, created int64
	var expires, days, start, end sql.NullInt64
	var zone sql.NullString
	err := c.db.QueryRowContext(ctx, `SELECT id, number, created_at, created_by, permission, client_reference, expires_at,
		hours_days, hours_start, hours_end, hours_zone FROM scope_revisions WHERE number = coalesce(?, number) ORDER BY number DESC LIMIT 1`, wanted).Scan(
		&id, &r.Number, &created, &r.CreatedBy, &r.Terms.Permission, &r.Reference, &expires, &days, &start, &end, &zone)
	if errors.Is(err, sql.ErrNoRows) {
		return Revision{}, ErrNoScope
	} else if err != nil {
		return Revision{}, err
	}
	r.CreatedAt = time.UnixMilli(created).UTC()
	if expires.Valid {
		r.Terms.Expires = time.UnixMilli(expires.Int64).UTC()
	}
	if days.Valid {
		loc, err := time.LoadLocation(zone.String)
		if err != nil {
			return Revision{}, fmt.Errorf("the testing hours use an unknown time zone: %w", err)
		}
		r.Terms.Hours = &scope.Hours{
			Days: scope.DaySet(days.Int64), Location: loc,
			Start: time.Duration(start.Int64) * time.Second, End: time.Duration(end.Int64) * time.Second,
		}
	}
	rows, err := c.db.QueryContext(ctx, `SELECT t.value, e.rule, coalesce(e.covers, ''), e.web_ports, e.confirmed
		FROM scope_entries e JOIN targets t ON t.id = e.target WHERE e.revision = ? ORDER BY e.id`, id)
	if err != nil {
		return Revision{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var value, ports, confirmed string
		var rule scope.Rule
		var covers scope.Covers
		if err := rows.Scan(&value, &rule, &covers, &ports, &confirmed); err != nil {
			return Revision{}, err
		}
		e, err := scope.ParseEntry(value)
		if err != nil {
			return Revision{}, fmt.Errorf("the saved scope holds %q: %w", value, err)
		}
		e.Rule, e.Covers = rule, covers
		e.WebPorts = nil
		if err := errors.Join(json.Unmarshal([]byte(ports), &e.WebPorts), json.Unmarshal([]byte(confirmed), &e.Confirmed)); err != nil {
			return Revision{}, fmt.Errorf("the saved scope for %s cannot be read: %w", value, err)
		}
		r.Entries = append(r.Entries, e)
	}
	return r, rows.Err()
}

// SaveLookup remembers a fresh answer, in case a later lookup fails.
func (c *Case) SaveLookup(ctx context.Context, name string, l scope.Lookup) error {
	if l.Stale {
		return errors.New("only a fresh lookup can be saved")
	}
	name, err := scope.ParseHost(name)
	if err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		_, err := tx.exec("INSERT OR REPLACE INTO name_lookups (name, addresses, alias, seen_at) VALUES (?, ?, ?, ?)",
			name, list(l.Addrs), l.Alias, tx.now.UnixMilli())
		return err
	})
}

// LastLookups returns the last known addresses of every name, marked as old.
func (c *Case) LastLookups(ctx context.Context) (map[string]scope.Lookup, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT name, addresses, alias FROM name_lookups")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]scope.Lookup{}
	for rows.Next() {
		var name, addresses string
		l := scope.Lookup{Stale: true}
		if err := rows.Scan(&name, &addresses, &l.Alias); err != nil {
			return nil, err
		}
		var addrs []netip.Addr
		if err := json.Unmarshal([]byte(addresses), &addrs); err != nil {
			return nil, err
		}
		l.Addrs = addrs
		out[name] = l
	}
	return out, rows.Err()
}
