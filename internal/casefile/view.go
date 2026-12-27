package casefile

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// query reads every row of a question into a list.
func query[T any](ctx context.Context, c *Case, q string, args []any, scan func(func(...any) error, *T) error) ([]T, error) {
	rows, err := c.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := scan(rows.Scan, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func when(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// Asset is something that was seen.
type Asset struct {
	Seen
	FirstSeen, LastSeen time.Time
}

// Assets lists everything that was seen.
func (c *Case) Assets(ctx context.Context) ([]Asset, error) {
	return query(ctx, c, "SELECT kind, value, first_seen, last_seen FROM assets ORDER BY id", nil, func(scan func(...any) error, a *Asset) error {
		var first, last int64
		err := scan(&a.Kind, &a.Value, &first, &last)
		a.FirstSeen, a.LastSeen = when(first), when(last)
		return err
	})
}

// PortSeen is one port the last time a scan looked at it, and when it was first
// seen.
type PortSeen struct {
	Service
	FirstSeen     time.Time
	FirstEvidence string
}

// Ports lists every port in its newest state, with its beginning. "Not tested"
// says nothing about a port, so anything else counts more.
func (c *Case) Ports(ctx context.Context) ([]PortSeen, error) {
	return query(ctx, c, `SELECT a.value, s.port, s.protocol, o.state, o.product, o.version, o.seen_at, e.number, f.seen_at, fe.number
		FROM services s JOIN assets a ON a.id = s.asset
		JOIN service_observations o ON o.id = (SELECT id FROM service_observations WHERE service = s.id
			ORDER BY state = 'not_tested', seen_at DESC, id DESC LIMIT 1)
		JOIN service_observations f ON f.id = (SELECT id FROM service_observations WHERE service = s.id ORDER BY seen_at, id LIMIT 1)
		JOIN evidence e ON e.id = o.evidence JOIN evidence fe ON fe.id = f.evidence ORDER BY a.value, s.protocol, s.port`, nil,
		func(scan func(...any) error, p *PortSeen) error {
			var at, first, number, firstNumber int64
			err := scan(&p.Host, &p.Port, &p.Protocol, &p.State, &p.Product, &p.Version, &at, &number, &first, &firstNumber)
			p.SeenAt, p.FirstSeen = when(at), when(first)
			p.Evidence, p.FirstEvidence = evidenceID(number), evidenceID(firstNumber)
			return err
		})
}

// EvidenceLine is a piece of evidence in a list.
type EvidenceLine struct {
	Evidence
	Command, ActionKind, Actor, Host string // empty unless an action made it
	Findings                         []string
}

// EvidenceList lists all evidence, newest first.
func (c *Case) EvidenceList(ctx context.Context) ([]EvidenceLine, error) {
	return query(ctx, c, `SELECT e.number, e.kind, coalesce(e.action, 0), e.file, e.sha256, e.size, e.incomplete, e.sensitive, e.type, e.created_at,
			coalesce(e.deleted_at, 0), coalesce(e.deleted_by, ''), coalesce(e.reason, ''),
			coalesce(a.command, ''), coalesce(a.kind, ''), coalesce(a.actor, ''), coalesce(a.tools_host, ''),
			(SELECT coalesce(json_group_array(printf('F-%03d', f.number)), '[]') FROM finding_evidence x JOIN findings f ON f.id = x.finding WHERE x.evidence = e.id)
		FROM evidence e LEFT JOIN actions a ON a.id = e.action ORDER BY e.number DESC`, nil,
		func(scan func(...any) error, l *EvidenceLine) error {
			var list string
			var err error
			l.Evidence, err = scanEvidence(func(v ...any) error {
				return scan(append(v, &l.Command, &l.ActionKind, &l.Actor, &l.Host, &list)...)
			})
			if err != nil {
				return err
			}
			return json.Unmarshal([]byte(list), &l.Findings)
		})
}

// Page is a web page that was seen.
type Page struct {
	PageSeen
	Evidence string
}

// Pages lists the web pages, newest first.
func (c *Case) Pages(ctx context.Context) ([]Page, error) {
	return query(ctx, c, `SELECT a.value, p.url, coalesce(p.status, 0), coalesce(p.size, 0), p.title, p.redirect, p.technologies, e.number
		FROM web_pages p JOIN assets a ON a.id = p.asset JOIN evidence e ON e.id = p.evidence ORDER BY p.id DESC LIMIT 5000`, nil,
		func(scan func(...any) error, p *Page) error {
			var tech string
			var number int64
			if err := scan(&p.Site, &p.URL, &p.Status, &p.Size, &p.Title, &p.Redirect, &tech, &number); err != nil {
				return err
			}
			p.Evidence = evidenceID(number)
			return json.Unmarshal([]byte(tech), &p.Technologies)
		})
}

// Lead is something a tool thinks may be wrong. It is not a finding.
type Lead struct {
	LeadSeen
	Evidence string
}

// Leads lists the leads nobody has dealt with.
func (c *Case) Leads(ctx context.Context) ([]Lead, error) {
	return query(ctx, c, `SELECT coalesce(a.value, ''), l.title, l.severity, e.number FROM leads l
		LEFT JOIN assets a ON a.id = l.asset JOIN evidence e ON e.id = l.evidence WHERE l.state = 'new' ORDER BY l.id DESC LIMIT 5000`, nil,
		func(scan func(...any) error, l *Lead) error {
			var number int64
			err := scan(&l.Site, &l.Title, &l.Severity, &number)
			l.Evidence = evidenceID(number)
			return err
		})
}

// Association is an address that a name led to, waiting for a person.
type Association struct {
	ID       int64
	Name     string
	Address  string
	Evidence string
	SeenAt   time.Time
}

// Pending lists the addresses nobody has decided about.
func (c *Case) Pending(ctx context.Context) ([]Association, error) {
	return query(ctx, c, `SELECT x.id, d.value, h.value, e.number, e.created_at FROM associations x JOIN assets d ON d.id = x.domain
		JOIN assets h ON h.id = x.address JOIN evidence e ON e.id = x.evidence WHERE x.state = 'pending' ORDER BY x.id`, nil,
		func(scan func(...any) error, a *Association) error {
			var number, at int64
			err := scan(&a.ID, &a.Name, &a.Address, &number, &at)
			a.Evidence, a.SeenAt = evidenceID(number), when(at)
			return err
		})
}

// Settle records what a person said about an address. The scope itself changes
// only through a new revision.
func (c *Case) Settle(ctx context.Context, who string, id int64, allow bool) error {
	if who == "agent" || who == "" {
		return fmt.Errorf("only a person can decide what an address belongs to")
	}
	state := "excluded"
	if allow {
		state = "allowed"
	}
	return c.Tx(ctx, func(tx *Tx) error {
		r, err := tx.exec("UPDATE associations SET state = ?, decided_by = ?, decided_at = ? WHERE id = ? AND state = 'pending'", state, who, tx.now.UnixMilli(), id)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return fmt.Errorf("this address was already decided")
		}
		return tx.Log(who, "address_"+state, map[string]any{"association": id})
	})
}

// Scopes lists every revision of the scope, newest first.
func (c *Case) Scopes(ctx context.Context) ([]Revision, error) {
	numbers, err := query(ctx, c, "SELECT number FROM scope_revisions ORDER BY number DESC", nil,
		func(scan func(...any) error, n *int64) error { return scan(n) })
	if err != nil {
		return nil, err
	}
	out := make([]Revision, 0, len(numbers))
	for _, n := range numbers {
		r, err := c.scope(ctx, sql.NullInt64{Int64: n, Valid: true})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// PortHistory lists everything that was ever seen on the ports of a host, oldest
// first. Port 0 means all of them.
func (c *Case) PortHistory(ctx context.Context, host string, port int) ([]Service, error) {
	return query(ctx, c, `SELECT a.value, s.port, s.protocol, o.state, o.product, o.version, o.seen_at, e.number
		FROM service_observations o JOIN services s ON s.id = o.service JOIN assets a ON a.id = s.asset JOIN evidence e ON e.id = o.evidence
		WHERE a.value = ?1 AND (?2 = 0 OR s.port = ?2) ORDER BY o.seen_at, o.id LIMIT 2000`, []any{host, port},
		func(scan func(...any) error, s *Service) error {
			var at, number int64
			err := scan(&s.Host, &s.Port, &s.Protocol, &s.State, &s.Product, &s.Version, &at, &number)
			s.SeenAt, s.Evidence = when(at), evidenceID(number)
			return err
		})
}
