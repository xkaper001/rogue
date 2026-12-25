package casefile

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

var ctx = context.Background()

func newCase(t *testing.T) *Case {
	t.Helper()
	c, err := Create(ctx, filepath.Join(t.TempDir(), "acme"), "acme-external")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func exec(t *testing.T, c *Case, query string, args ...any) {
	t.Helper()
	if _, err := c.db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func count(t *testing.T, c *Case, query string, args ...any) (n int) {
	t.Helper()
	if err := c.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func TestCreateAndOpen(t *testing.T) {
	c := newCase(t)
	if c.Name() != "acme-external" || c.ID() == "" {
		t.Errorf("name %q, id %q", c.Name(), c.ID())
	}
	for _, p := range []string{".rogue", ".rogue/vpn", "evidence", "reports", "exports"} {
		if fi, err := os.Stat(filepath.Join(c.Dir(), p)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v, %v", p, fi, err)
		}
	}
	for _, p := range []string{".rogue/case.sqlite", ".rogue/case.sqlite-wal", ".rogue/workspace.json", ".rogue/lock"} {
		if fi, err := os.Stat(filepath.Join(c.Dir(), p)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", p, fi, err)
		}
	}
	if n := count(t, c, "PRAGMA foreign_keys"); n != 1 {
		t.Error("foreign keys are off")
	}
	if n := count(t, c, "PRAGMA secure_delete"); n != 1 {
		t.Error("secure delete is off")
	}
	id := c.ID()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(ctx, c.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.ID() != id {
		t.Error("the workspace changed its ID")
	}
	if _, err := Create(ctx, c.Dir(), "x"); err == nil {
		t.Error("Create replaced an existing workspace")
	}
	if _, err := Open(ctx, t.TempDir()); !errors.Is(err, ErrNotWorkspace) {
		t.Errorf("opening an empty folder: %v", err)
	}
}

func TestOnlyOneCopyMayOpen(t *testing.T) {
	c := newCase(t)
	_, err := Open(ctx, c.Dir())
	var busy *InUseError
	if !errors.As(err, &busy) || !strings.Contains(busy.Where, "process") {
		t.Fatalf("second open: %v", err)
	}
	_ = c.Close()
	again, err := Open(ctx, c.Dir())
	if err != nil {
		t.Fatalf("open after close: %v", err)
	}
	_ = again.Close()
}

func TestNumbersAreNeverShared(t *testing.T) {
	c := newCase(t)
	var mu sync.Mutex
	seen := map[int64]bool{}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			err := c.Tx(ctx, func(tx *Tx) error {
				n, err := tx.Next("E")
				mu.Lock()
				defer mu.Unlock()
				if seen[n] {
					t.Errorf("E-%03d was given out twice", n)
				}
				seen[n] = true
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	// A failed change gives its number back.
	_ = c.Tx(ctx, func(tx *Tx) error { _, _ = tx.Next("E"); return errors.New("no") })
	if n := count(t, c, "SELECT last FROM counters WHERE prefix = 'E'"); n != 20 {
		t.Errorf("last number %d, want 20", n)
	}
}

func testMigrations(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, sql := range files {
		m["migrations/"+name] = &fstest.MapFile{Data: []byte(sql)}
	}
	return m
}

func TestMigrations(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "case.sqlite")
	db, err := openDB(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	version := func() (n int) {
		_ = db.QueryRow("PRAGMA user_version").Scan(&n)
		return n
	}
	one := map[string]string{"001_a.sql": "CREATE TABLE a (x TEXT); INSERT INTO a VALUES ('kept');"}
	backups := filepath.Join(dir, "backups")
	if err := migrate(ctx, db, testMigrations(one), backups); err != nil || version() != 1 {
		t.Fatalf("first: version %d, %v", version(), err)
	}
	if files, _ := os.ReadDir(backups); len(files) != 0 {
		t.Error("a new case needs no backup")
	}

	// A step that fails halfway changes nothing.
	broken := map[string]string{"001_a.sql": one["001_a.sql"], "002_b.sql": "ALTER TABLE a ADD y TEXT; CREATE TABLE oops ("}
	if err := migrate(ctx, db, testMigrations(broken), backups); err == nil || version() != 1 {
		t.Fatalf("broken: version %d, %v", version(), err)
	}
	if _, err := db.Exec("SELECT y FROM a"); err == nil {
		t.Error("half a migration stayed behind")
	}
	files, _ := os.ReadDir(backups)
	if len(files) != 1 {
		t.Fatalf("%d backups, want 1", len(files))
	}
	saved := filepath.Join(backups, files[0].Name())
	if fi, _ := os.Stat(saved); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode())
	}
	old, err := sql.Open("sqlite", saved)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	var x string
	if err := old.QueryRow("SELECT x FROM a").Scan(&x); err != nil || x != "kept" {
		t.Errorf("backup holds %q, %v", x, err)
	}

	two := map[string]string{"001_a.sql": one["001_a.sql"], "002_b.sql": "ALTER TABLE a ADD y TEXT;"}
	if err := migrate(ctx, db, testMigrations(two), backups); err != nil || version() != 2 {
		t.Fatalf("second: version %d, %v", version(), err)
	}
	if err := migrate(ctx, db, testMigrations(one), backups); err == nil {
		t.Error("a case from a newer Rogue must be refused")
	}
	gap := map[string]string{"001_a.sql": "", "003_c.sql": ""}
	if err := migrate(ctx, db, testMigrations(gap), backups); err == nil {
		t.Error("a missing number must be refused")
	}
}

func TestScopeRevisions(t *testing.T) {
	c := newCase(t)
	if _, err := c.CurrentScope(ctx); !errors.Is(err, ErrNoScope) {
		t.Errorf("a new case has no scope yet: %v", err)
	}
	var entries []scope.Entry
	for _, s := range []string{"10.0.0.0/24", "!10.0.0.10", "app.acme.test", "*.acme.test", "!https://www.acme.test/pay", "2001:db8::/64"} {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	entries[2].Covers = scope.WholeServer
	entries[2].WebPorts = []uint16{443, 8443}
	entries[2].Confirmed = []netip.Addr{netip.MustParseAddr("203.0.113.5")}
	rev := Revision{
		Reference: "ACME-2026-114", Entries: entries,
		Terms: scope.Terms{
			Permission: scope.Client, Expires: time.Date(2027, 1, 16, 0, 0, 0, 0, time.UTC),
			Hours: &scope.Hours{Days: scope.Weekdays(1, 2), Start: 9 * time.Hour, End: 17 * time.Hour, Location: time.UTC},
		},
	}
	n, err := c.SaveScope(ctx, "operator", rev)
	if err != nil || n != 1 {
		t.Fatalf("SaveScope = %d, %v", n, err)
	}
	got, err := c.CurrentScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 1 || got.Reference != rev.Reference || !got.Terms.Expires.Equal(rev.Terms.Expires) || *got.Terms.Hours != *rev.Terms.Hours {
		t.Errorf("read back %+v", got)
	}
	sc := scope.Context{Entries: got.Entries, Lookups: map[string]scope.Lookup{
		"app.acme.test": {Addrs: entries[2].Confirmed}, "www.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.9")}},
	}}
	for host, want := range map[string]scope.Verdict{"10.0.0.5": scope.InScope, "10.0.0.10": scope.Refused, "203.0.113.5": scope.Pending} {
		if d := sc.Check(scope.Target{Addrs: scope.Single(netip.MustParseAddr(host))}); d.Verdict != want {
			t.Errorf("%s is %v after reading back, want %v", host, d.Verdict, want)
		}
	}
	if d := sc.Check(scope.Target{Host: "app.acme.test"}); d.Verdict != scope.InScope {
		t.Errorf("whole server was lost: %v %s", d.Verdict, d.Reason)
	}

	rev.Entries = rev.Entries[:2]
	if n, err := c.SaveScope(ctx, "operator", rev); err != nil || n != 2 {
		t.Fatalf("second revision = %d, %v", n, err)
	}
	if n := count(t, c, "SELECT count(*) FROM targets"); n != 6 {
		t.Errorf("%d targets, want the same 6", n)
	}
	for _, q := range []string{"UPDATE scope_entries SET rule = 'include'", "DELETE FROM scope_entries", "UPDATE scope_revisions SET permission = 'client'", "DELETE FROM scope_revisions"} {
		if _, err := c.db.Exec(q); err == nil {
			t.Errorf("%s was allowed", q)
		}
	}
	if _, err := c.SaveScope(ctx, "operator", Revision{}); err == nil {
		t.Error("a revision without a permission answer was saved")
	}
	bad := rev
	bad.Terms.Hours = &scope.Hours{}
	if _, err := c.SaveScope(ctx, "operator", bad); err == nil {
		t.Error("a revision with broken hours was saved")
	}
}

func TestLookupsAreRemembered(t *testing.T) {
	c := newCase(t)
	a := []netip.Addr{netip.MustParseAddr("10.0.0.77"), netip.MustParseAddr("2001:db8::7")}
	if err := c.SaveLookup(ctx, "payroll.acme.test", scope.Lookup{Addrs: a[:1]}); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveLookup(ctx, "payroll.acme.test", scope.Lookup{Addrs: a, Alias: "x.test"}); err != nil {
		t.Fatal(err)
	}
	got, err := c.LastLookups(ctx)
	l := got["payroll.acme.test"]
	if err != nil || len(l.Addrs) != 2 || l.Alias != "x.test" || !l.Stale {
		t.Errorf("LastLookups = %+v, %v", got, err)
	}
	if c.SaveLookup(ctx, "payroll.acme.test", scope.Lookup{Stale: true}) == nil {
		t.Error("an old answer was saved as a new one")
	}
}

func TestLogChain(t *testing.T) {
	c := newCase(t)
	add := func(event string) {
		t.Helper()
		if err := c.Tx(ctx, func(tx *Tx) error { return tx.Log("operator", event, map[string]any{"command": "nmap <x> & y"}) }); err != nil {
			t.Fatal(err)
		}
	}
	add("one")
	add("two")
	add("three")
	head, err := c.VerifyLog(ctx)
	if err != nil || len(head) != 64 {
		t.Fatalf("VerifyLog = %q, %v", head, err)
	}
	if _, err := c.db.Exec("UPDATE log SET actor = 'agent' WHERE event = 'two'"); err == nil {
		t.Error("the log was changed")
	}
	if _, err := c.db.Exec("DELETE FROM log"); err == nil {
		t.Error("the log was deleted")
	}
	// Someone with the file can remove the triggers. The chain still tells.
	exec(t, c, "DROP TRIGGER log_no_update")
	exec(t, c, "DROP TRIGGER log_no_delete")
	exec(t, c, "UPDATE log SET actor = 'agent' WHERE event = 'two'")
	if _, err := c.VerifyLog(ctx); err == nil {
		t.Error("an edited entry was not noticed")
	}
	exec(t, c, "UPDATE log SET actor = 'operator' WHERE event = 'two'")
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Errorf("the restored log should be fine: %v", err)
	}
	exec(t, c, "DELETE FROM log WHERE event = 'two'")
	if _, err := c.VerifyLog(ctx); err == nil {
		t.Error("a removed entry was not noticed")
	}
}

func TestDatabaseEnforcesValues(t *testing.T) {
	c := newCase(t)
	for _, q := range []string{
		"INSERT INTO findings (number, written_by, title, severity) VALUES (1, 'agent', 'x', 'critical')",
		"INSERT INTO findings (number, written_by, title, severity, state) VALUES (1, 'agent', 'x', 'low', 'draft')",
		"INSERT INTO services (asset, port, protocol) VALUES (99, 80, 'tcp')",
		"INSERT INTO assets (kind, value, first_seen, last_seen) VALUES ('host', 'x', 'today', 1)",
		"INSERT INTO evidence (number, kind, file, sha256, size, created_at) VALUES (1, 'output', 'f', 'short', 1, 1)",
	} {
		if _, err := c.db.Exec(q); err == nil {
			t.Errorf("%s was allowed", q)
		}
	}
}

// Every foreign key needs an index, as docs/11-database.md says.
func TestForeignKeysAreIndexed(t *testing.T) {
	c := newCase(t)
	rows, err := c.db.Query(`SELECT m.name, f."from" FROM sqlite_schema m, pragma_foreign_key_list(m.name) f
		WHERE m.type = 'table' AND NOT EXISTS (
			SELECT 1 FROM pragma_index_list(m.name) i, pragma_index_info(i.name) k WHERE k.seqno = 0 AND k.name = f."from")`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		t.Errorf("%s.%s has no index", table, column)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "workspace.json")
	for _, v := range []string{"one", "two"} {
		if err := writeJSON(p, map[string]string{"v": v}); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if !json.Valid(b) || !bytes.Contains(b, []byte("two")) {
		t.Errorf("file holds %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "*")); len(left) != 1 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

func TestReadingAfterCloseIsAnError(t *testing.T) {
	c := newCase(t)
	if err := errors.Join(c.Close(), c.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Setting(ctx, "goal"); err == nil {
		t.Error("it reads from a closed case")
	}
	if err := c.SetSetting(ctx, "operator", "goal", "x"); err == nil {
		t.Error("it writes to a closed case")
	}
}
