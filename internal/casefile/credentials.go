package casefile

import (
	"context"
	"database/sql"
	"errors"
)

// CredentialSource says where the value of a credential is kept.
type CredentialSource string

// The sources.
const (
	Keychain    CredentialSource = "keychain"
	Environment CredentialSource = "environment"
)

// Credential points to a value that Rogue never saves itself.
type Credential struct {
	Name      string
	Source    CredentialSource
	Reference string
}

// AddCredential saves where a credential can be found. Only a person may.
func (c *Case) AddCredential(ctx context.Context, who string, cred Credential) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("INSERT INTO credentials (name, source, reference, added_by, added_at) VALUES (?, ?, ?, ?, ?)",
			cred.Name, cred.Source, cred.Reference, who, tx.now.UnixMilli()); err != nil {
			return err
		}
		return tx.Log(who, "credential_added", map[string]any{"name": cred.Name, "source": cred.Source})
	})
}

// RemoveCredential forgets where a credential is.
func (c *Case) RemoveCredential(ctx context.Context, who, name string) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("DELETE FROM credentials WHERE name = ?", name); err != nil {
			return err
		}
		return tx.Log(who, "credential_removed", map[string]any{"name": name})
	})
}

// Credentials lists the known credentials.
func (c *Case) Credentials(ctx context.Context) ([]Credential, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT name, source, reference FROM credentials ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Credential
	for rows.Next() {
		var cred Credential
		if err := rows.Scan(&cred.Name, &cred.Source, &cred.Reference); err != nil {
			return nil, err
		}
		out = append(out, cred)
	}
	return out, rows.Err()
}

// Setting returns a saved answer, or "" if there is none.
func (c *Case) Setting(ctx context.Context, name string) (value string, err error) {
	err = c.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE name = ?", name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// SetSetting saves an answer. The agent cannot change its own limits.
func (c *Case) SetSetting(ctx context.Context, who, name, value string) error {
	if who == "agent" || who == "" {
		return errPersonOnly
	}
	return c.Tx(ctx, func(tx *Tx) error {
		if _, err := tx.exec("INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)", name, value); err != nil {
			return err
		}
		return tx.Log(who, "setting_changed", map[string]any{"name": name, "value": value})
	})
}
