package casefile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// migrate runs the numbered steps a database has not had yet. Each step is one
// transaction. An existing case is copied to the backups folder first.
func migrate(ctx context.Context, db *sql.DB, files fs.FS, backups string) error {
	names, err := fs.Glob(files, "migrations/*.sql") // sorted by name
	if err != nil {
		return err
	}
	for i, name := range names {
		if want := fmt.Sprintf("%03d_", i+1); filepath.Base(name)[:min(4, len(filepath.Base(name)))] != want {
			return fmt.Errorf("migration %s should start with %s", name, want)
		}
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("reading the case database: %w", err)
	}
	if version > len(names) {
		return errors.New("this case was saved by a newer version of Rogue")
	}
	if version == len(names) {
		return nil
	}
	if version > 0 {
		if err := backup(ctx, db, backups, version); err != nil {
			return fmt.Errorf("copying the case before updating it: %w", err)
		}
	}
	for i := version; i < len(names); i++ {
		text, err := fs.ReadFile(files, names[i])
		if err != nil {
			return err
		}
		if err := step(ctx, db, string(text), i+1); err != nil {
			return fmt.Errorf("updating the case with %s: %w", names[i], err)
		}
	}
	return nil
}

func step(ctx context.Context, db *sql.DB, text string, version int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, text); err == nil {
		_, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", version))
	}
	if err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

func backup(ctx context.Context, db *sql.DB, dir string, version int) error {
	if err := os.MkdirAll(dir, privateDir); err != nil {
		return err
	}
	name := filepath.Join(dir, fmt.Sprintf("case-v%d-%s.sqlite", version, time.Now().UTC().Format("20060102T150405.000000000")))
	// SQLite accepts an empty file here, and keeps its mode.
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, private)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err = db.ExecContext(ctx, "VACUUM INTO ?", name); err != nil {
		return errors.Join(err, os.Remove(name))
	}
	return nil
}
