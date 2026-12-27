package casefile

import "context"

// Pin is something in the graph that stays on top.
type Pin struct{ Type, Label string }

// Pins lists what a person pinned.
func (c *Case) Pins(ctx context.Context) ([]Pin, error) {
	return query(ctx, c, "SELECT type, label FROM graph_pins ORDER BY type, label", nil,
		func(scan func(...any) error, p *Pin) error { return scan(&p.Type, &p.Label) })
}

// SetPin pins something, or lets it go. It only changes how the graph is drawn,
// so it is not in the log.
func (c *Case) SetPin(ctx context.Context, p Pin, on bool) error {
	return c.Tx(ctx, func(tx *Tx) error {
		q := "DELETE FROM graph_pins WHERE type = ? AND label = ?"
		if on {
			q = "INSERT INTO graph_pins (type, label) VALUES (?, ?) ON CONFLICT DO NOTHING"
		}
		_, err := tx.exec(q, p.Type, p.Label)
		return err
	})
}

// Led lists the evidence in which a name led to an address, by "name address".
// Deleted evidence is not among it.
func (c *Case) Led(ctx context.Context) (map[string]string, error) {
	type row struct{ way, evidence string }
	rows, err := query(ctx, c, `SELECT d.value || ' ' || h.value, printf('E-%03d', e.number) FROM associations x JOIN assets d ON d.id = x.domain
		JOIN assets h ON h.id = x.address JOIN evidence e ON e.id = x.evidence WHERE e.deleted_at IS NULL`, nil,
		func(scan func(...any) error, r *row) error { return scan(&r.way, &r.evidence) })
	out := map[string]string{}
	for _, r := range rows {
		out[r.way] = r.evidence
	}
	return out, err
}
