package casefile

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Log adds an entry in the same change as whatever it describes. Details must
// never hold evidence content or a credential, because the log is kept forever.
func (t *Tx) Log(actor, event string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	d, err := json.Marshal(details) // sorts the keys
	if err != nil {
		return err
	}
	var id int64
	var prev string
	err = t.tx.QueryRowContext(t.ctx, "SELECT id, hash FROM log ORDER BY id DESC LIMIT 1").Scan(&id, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	id++
	at := t.now.UnixMilli()
	_, err = t.exec("INSERT INTO log (id, at, actor, event, details, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
		id, at, actor, event, string(d), prev, logHash(prev, id, at, actor, event, string(d)))
	return err
}

// logHash covers every field. JSON keeps the borders between them clear.
func logHash(prev string, id, at int64, actor, event, details string) string {
	b, _ := json.Marshal([]any{prev, id, at, actor, event, details}) // cannot fail for these types
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyLog checks the whole chain and returns the latest hash, which reports
// print. An empty log has an empty hash.
func (c *Case) VerifyLog(ctx context.Context) (head string, err error) {
	rows, err := c.db.QueryContext(ctx, "SELECT id, at, actor, event, details, prev_hash, hash FROM log ORDER BY id")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for next := int64(1); rows.Next(); next++ {
		var id, at int64
		var actor, event, details, prev, hash string
		if err := rows.Scan(&id, &at, &actor, &event, &details, &prev, &hash); err != nil {
			return "", err
		}
		if id != next || prev != head || hash != logHash(prev, id, at, actor, event, details) {
			return "", fmt.Errorf("the log was changed at entry %d", next)
		}
		head = hash
	}
	return head, rows.Err()
}

// Exported writes down what left the workspace.
func (c *Case) Exported(ctx context.Context, who string, details map[string]any) error {
	return c.Tx(ctx, func(tx *Tx) error { return tx.Log(who, "exported", details) })
}
