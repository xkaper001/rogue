package casefile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Aliases lists the real name behind each alias, such as HOST-1.
func (c *Case) Aliases(ctx context.Context) (map[string]string, error) {
	type pair struct{ alias, value string }
	list, err := query(ctx, c, "SELECT printf('%s-%d', kind, number), value FROM aliases", nil, func(scan func(...any) error, p *pair) error {
		return scan(&p.alias, &p.value)
	})
	out := map[string]string{}
	for _, p := range list {
		out[p.alias] = p.value
	}
	return out, err
}

// Alias returns the alias of a host or a domain, and makes one if it has none.
// It never changes afterwards.
func (c *Case) Alias(ctx context.Context, kind, value string) (alias string, err error) {
	err = c.Tx(ctx, func(tx *Tx) error {
		var number int64
		err := tx.tx.QueryRowContext(ctx, "SELECT kind, number FROM aliases WHERE value = ?", value).Scan(&kind, &number)
		if errors.Is(err, sql.ErrNoRows) {
			err = tx.tx.QueryRowContext(ctx, `INSERT INTO aliases (kind, number, value)
				SELECT ?1, coalesce(max(number), 0) + 1, ?2 FROM aliases WHERE kind = ?1 RETURNING number`, kind, value).Scan(&number)
		}
		alias = fmt.Sprintf("%s-%d", kind, number)
		return err
	})
	return alias, err
}
