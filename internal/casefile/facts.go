package casefile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AssetKind says what an asset is.
type AssetKind string

// The kinds.
const (
	HostAsset   AssetKind = "host"
	DomainAsset AssetKind = "domain"
	AppAsset    AssetKind = "app"
)

// PortState is what a scan said about a port.
type PortState string

// The states.
const (
	PortOpen         PortState = "open"
	PortClosed       PortState = "closed"
	PortFiltered     PortState = "filtered"
	PortOpenFiltered PortState = "open_filtered"
	PortNotTested    PortState = "not_tested"
)

// Facts are what one piece of evidence says. They are saved together or not at
// all, and go when the evidence is deleted.
type Facts struct {
	SeenAt    time.Time     `json:"seen_at,omitzero"` // when the tool saw it. Zero means now
	Assets    []Seen        `json:"assets,omitempty"`
	Services  []ServiceSeen `json:"services,omitempty"`
	Pages     []PageSeen    `json:"pages,omitempty"`
	Leads     []LeadSeen    `json:"leads,omitempty"`
	Addresses []AddressSeen `json:"addresses,omitempty"`

	Incomplete bool   `json:"incomplete"`        // a parser stopped early
	Problem    string `json:"problem,omitempty"` // why
}

// Seen is something that answered or was named.
type Seen struct {
	Kind  AssetKind `json:"kind"`
	Value string    `json:"value"`
}

// ServiceSeen is one port at one moment.
type ServiceSeen struct {
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"`
	State    PortState `json:"state"`
	Product  string    `json:"product,omitempty"`
	Version  string    `json:"version,omitempty"`
	Inferred bool      `json:"inferred,omitempty"` // worked out rather than observed
}

// PageSeen is one web page that answered.
type PageSeen struct {
	Site         string   `json:"site"`
	URL          string   `json:"url"`
	Status       int      `json:"status"`
	Size         int64    `json:"size"`
	Title        string   `json:"title,omitempty"`
	Redirect     string   `json:"redirect,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
}

// LeadSeen is something a tool thinks may be wrong. It is not a finding.
type LeadSeen struct {
	Site     string `json:"site,omitempty"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
}

// AddressSeen links a name to an address. It waits for review and never widens
// the scope.
type AddressSeen struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// Record saves what a piece of evidence says.
func (c *Case) Record(ctx context.Context, number int64, f Facts) error {
	return c.Tx(ctx, func(tx *Tx) error {
		var id int64
		err := tx.tx.QueryRowContext(ctx, "SELECT id FROM evidence WHERE number = ? AND deleted_at IS NULL", number).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("there is no %s to record facts from", evidenceID(number))
		} else if err != nil {
			return err
		}
		return tx.record(id, evidenceID(number), f)
	})
}

func (t *Tx) record(evidence int64, name string, f Facts) error {
	seen := t.now
	// A file cannot claim to come from the future, or it would always win.
	if !f.SeenAt.IsZero() && f.SeenAt.Before(seen) {
		seen = f.SeenAt
	}
	at := seen.UnixMilli()
	assets := map[Seen]int64{}
	asset := func(a Seen) (int64, error) {
		if id, ok := assets[a]; ok {
			return id, nil
		}
		var id int64
		err := t.tx.QueryRowContext(t.ctx, `INSERT INTO assets (kind, value, first_seen, last_seen) VALUES (?, ?, ?, ?)
			ON CONFLICT (kind, value) DO UPDATE SET first_seen = min(first_seen, excluded.first_seen), last_seen = max(last_seen, excluded.last_seen)
			RETURNING id`, a.Kind, a.Value, at, at).Scan(&id)
		assets[a] = id
		return id, err
	}
	var search strings.Builder
	for _, a := range f.Assets {
		if _, err := asset(a); err != nil {
			return err
		}
		fmt.Fprintln(&search, a.Value)
	}
	for _, s := range f.Services {
		host, err := asset(Seen{HostAsset, s.Host})
		if err != nil {
			return err
		}
		var service int64
		// The update changes nothing. It makes the ID come back.
		if err := t.tx.QueryRowContext(t.ctx, `INSERT INTO services (asset, port, protocol) VALUES (?, ?, ?)
			ON CONFLICT (asset, port, protocol) DO UPDATE SET port = excluded.port RETURNING id`, host, s.Port, s.Protocol).Scan(&service); err != nil {
			return err
		}
		basis := "observed"
		if s.Inferred {
			basis = "inferred"
		}
		if _, err := t.exec(`INSERT INTO service_observations (service, state, product, version, seen_at, evidence, basis) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			service, s.State, s.Product, s.Version, at, evidence, basis); err != nil {
			return err
		}
		fmt.Fprintln(&search, s.Host, s.Port, s.Protocol, s.State, s.Product, s.Version)
	}
	for _, p := range f.Pages {
		app, err := asset(Seen{AppAsset, p.Site})
		if err != nil {
			return err
		}
		if _, err := t.exec(`INSERT INTO web_pages (asset, url, status, size, title, redirect, technologies, evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			app, p.URL, p.Status, p.Size, p.Title, p.Redirect, list(p.Technologies), evidence); err != nil {
			return err
		}
		fmt.Fprintln(&search, p.URL, p.Status, p.Title, strings.Join(p.Technologies, " "))
	}
	for _, l := range f.Leads {
		var app any
		if l.Site != "" {
			id, err := asset(Seen{AppAsset, l.Site})
			if err != nil {
				return err
			}
			app = id
		}
		if _, err := t.exec("INSERT INTO leads (evidence, asset, title, severity) VALUES (?, ?, ?, ?)", evidence, app, l.Title, l.Severity); err != nil {
			return err
		}
		fmt.Fprintln(&search, l.Title)
	}
	for _, a := range f.Addresses {
		domain, err1 := asset(Seen{DomainAsset, a.Name})
		host, err2 := asset(Seen{HostAsset, a.Address})
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		// What a person already decided stays.
		if _, err := t.exec("INSERT INTO associations (domain, address, evidence) VALUES (?, ?, ?) ON CONFLICT (domain, address) DO NOTHING", domain, host, evidence); err != nil {
			return err
		}
		fmt.Fprintln(&search, a.Name, a.Address)
	}
	if search.Len() > 0 {
		if _, err := t.exec("INSERT INTO search (kind, record, text) VALUES ('evidence', ?, ?)", name, search.String()); err != nil {
			return err
		}
	}
	return t.Log("rogue", "facts_recorded", map[string]any{
		"evidence": name, "assets": len(f.Assets), "services": len(f.Services), "pages": len(f.Pages),
		"leads": len(f.Leads), "addresses": len(f.Addresses), "incomplete": f.Incomplete,
	})
}

// Service is the newest that is known about a port.
type Service struct {
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"`
	State    PortState `json:"state"`
	Product  string    `json:"product,omitempty"`
	Version  string    `json:"version,omitempty"`
	SeenAt   time.Time `json:"seen_at"`
	Evidence string    `json:"evidence"`
}

// Services lists every port in its newest state.
func (c *Case) Services(ctx context.Context) ([]Service, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT a.value, s.port, s.protocol, o.state, o.product, o.version, o.seen_at, e.number
		FROM services s JOIN assets a ON a.id = s.asset
		JOIN service_observations o ON o.id = (SELECT id FROM service_observations WHERE service = s.id ORDER BY seen_at DESC, id DESC LIMIT 1)
		JOIN evidence e ON e.id = o.evidence ORDER BY a.value, s.protocol, s.port`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		var s Service
		var at, number int64
		if err := rows.Scan(&s.Host, &s.Port, &s.Protocol, &s.State, &s.Product, &s.Version, &at, &number); err != nil {
			return nil, err
		}
		s.SeenAt, s.Evidence = time.UnixMilli(at).UTC(), evidenceID(number)
		out = append(out, s)
	}
	return out, rows.Err()
}

// ImportedBefore returns the evidence made from the same file, if there is any.
func (c *Case) ImportedBefore(ctx context.Context, sha256 string) (Evidence, bool, error) {
	e, err := scanEvidence(c.db.QueryRowContext(ctx, "SELECT "+evidenceColumns+" FROM evidence WHERE sha256 = ? AND kind = 'import' AND deleted_at IS NULL", sha256).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, false, nil
	}
	return e, err == nil, err
}

// Change applies fn to all text that came from a target, for example to hide
// credentials in it.
func (f *Facts) Change(fn func(string) string) {
	for i := range f.Assets {
		f.Assets[i].Value = fn(f.Assets[i].Value)
	}
	for i := range f.Services {
		f.Services[i].Product, f.Services[i].Version = fn(f.Services[i].Product), fn(f.Services[i].Version)
	}
	for i := range f.Pages {
		p := &f.Pages[i]
		p.Site, p.URL, p.Title, p.Redirect = fn(p.Site), fn(p.URL), fn(p.Title), fn(p.Redirect)
		for j := range p.Technologies {
			p.Technologies[j] = fn(p.Technologies[j])
		}
	}
	for i := range f.Leads {
		f.Leads[i].Site, f.Leads[i].Title = fn(f.Leads[i].Site), fn(f.Leads[i].Title)
	}
}
