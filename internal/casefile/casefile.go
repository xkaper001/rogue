// Package casefile owns a workspace folder and its database.
package casefile

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "modernc.org/sqlite" // the database driver
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotWorkspace means the folder holds no Rogue workspace.
var ErrNotWorkspace = errors.New("this folder is not a Rogue workspace")

// InUseError means another copy of Rogue has the workspace open.
type InUseError struct{ Where string }

func (e *InUseError) Error() string { return "this workspace is already open in " + e.Where }

const (
	private    = 0o600
	privateDir = 0o700
)

type settings struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Name    string `json:"name"`
}

// Case is an open workspace. Only one copy of Rogue can hold it at a time.
type Case struct {
	dir      string
	settings settings
	db       *sql.DB
	lock     *os.File
}

// Dir is the workspace folder.
func (c *Case) Dir() string { return c.dir }

// ID identifies the workspace for good.
func (c *Case) ID() string { return c.settings.ID }

// Name is what the operator called the workspace.
func (c *Case) Name() string { return c.settings.Name }

func (c *Case) internal(parts ...string) string {
	return filepath.Join(append([]string{c.dir, ".rogue"}, parts...)...)
}

// Create makes a new workspace. It never replaces an existing one.
func Create(ctx context.Context, dir, name string) (*Case, error) {
	c := &Case{dir: dir, settings: settings{Version: 1, ID: rand.Text(), Name: name}}
	if err := os.MkdirAll(dir, privateDir); err != nil {
		return nil, err
	}
	// Mkdir fails if the folder is there, so two copies cannot both create it.
	if err := os.Mkdir(c.internal(), privateDir); err != nil {
		return nil, fmt.Errorf("creating the workspace: %w", err)
	}
	for _, d := range []string{c.internal("vpn"), filepath.Join(dir, "evidence"), filepath.Join(dir, "reports"), filepath.Join(dir, "exports")} {
		if err := os.MkdirAll(d, privateDir); err != nil {
			return nil, err
		}
	}
	if err := writeJSON(c.internal("workspace.json"), c.settings); err != nil {
		return nil, err
	}
	return Open(ctx, dir)
}

// Open opens a workspace, and brings its database up to date.
func Open(ctx context.Context, dir string) (_ *Case, err error) {
	c := &Case{dir: dir}
	b, err := os.ReadFile(c.internal("workspace.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotWorkspace
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &c.settings); err != nil || c.settings.ID == "" {
		return nil, fmt.Errorf("the workspace settings cannot be read: %w", errors.Join(ErrNotWorkspace, err))
	}
	if c.settings.Version != 1 {
		return nil, errors.New("this workspace was made by a newer version of Rogue")
	}
	if c.lock, err = takeLock(c.internal("lock")); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if c.db, err = openDB(ctx, c.internal("case.sqlite")); err != nil {
		return nil, err
	}
	if err = migrate(ctx, c.db, migrations, c.internal("backups")); err != nil {
		return nil, err
	}
	if err = c.interrupt(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Close closes the database and lets another copy of Rogue open the workspace.
//
// Reading or writing afterwards is an error, not a crash: a screen may still be
// loading when its workspace closes.
func (c *Case) Close() error {
	var errs []error
	if c.db != nil {
		errs = append(errs, c.db.Close())
	}
	if c.lock != nil {
		errs = append(errs, c.lock.Close()) // this also drops the lock
		c.lock = nil
	}
	return errors.Join(errs...)
}

// takeLock uses a lock the system drops by itself if Rogue crashes.
func takeLock(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, private)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		defer f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("locking the workspace: %w", err)
		}
		where, _ := io.ReadAll(io.LimitReader(f, 200))
		if len(where) == 0 {
			where = []byte("another process")
		}
		return nil, &InUseError{Where: string(where)}
	}
	host, _ := os.Hostname()
	where := fmt.Sprintf("process %d on %s", os.Getpid(), host)
	if err := errors.Join(f.Truncate(0), writeAt(f, where)); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func writeAt(f *os.File, s string) error {
	_, err := f.WriteAt([]byte(s), 0)
	return err
}

func openDB(ctx context.Context, file string) (*sql.DB, error) {
	// Create it first, so that it is never readable by others.
	f, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE, private)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)", "secure_delete(1)", "trusted_schema(0)",
	}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: file}).EscapedPath(), RawQuery: q.Encode()}).String())
	if err != nil {
		return nil, err
	}
	// One connection keeps writes in order. Rogue is the only user.
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("opening the case database: %w", err), db.Close())
	}
	return db, nil
}

// Tx is one change to the case. All of it is saved, or none of it.
type Tx struct {
	tx  *sql.Tx
	ctx context.Context
	now time.Time
}

// Tx runs fn as one change. Do not use the Case itself inside fn.
func (c *Case) Tx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Tx{tx: tx, ctx: ctx, now: time.Now()}); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

func (t *Tx) exec(query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(t.ctx, query, args...)
}

func (t *Tx) insert(query string, args ...any) (int64, error) {
	r, err := t.exec(query, args...)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// Next gives out the next readable number for T, E, F or R.
func (t *Tx) Next(prefix string) (n int64, err error) {
	err = t.tx.QueryRowContext(t.ctx, "UPDATE counters SET last = last + 1 WHERE prefix = ? RETURNING last", prefix).Scan(&n)
	return n, err
}

// writeJSON replaces a file in one step, so a crash never leaves half of it.
func writeJSON(name string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(name), "."+strings.TrimSuffix(filepath.Base(name), ".json")+"-*") // mode 600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
