package casefile

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EvidenceKind says where evidence came from.
type EvidenceKind string

// The kinds of evidence.
const (
	Output     EvidenceKind = "output"
	Import     EvidenceKind = "import"
	Note       EvidenceKind = "note"
	Screenshot EvidenceKind = "screenshot"
)

// ErrDeleted means a person removed the content. The record is kept.
var ErrDeleted = errors.New("the content of this evidence was deleted")

// NewEvidence describes evidence that is about to be saved.
type NewEvidence struct {
	Kind       EvidenceKind
	Action     int64 // the action that made it, or 0
	Incomplete bool
	Sensitive  bool   // it holds a credential
	Type       string // what it is, if it is not text
	// SearchText is what search may find. Credentials must already be hidden
	// in it, because only the original may hold them.
	SearchText string
	// Facts are saved in the same step, for an import that must be all or
	// nothing. Output from a tool is saved first and read afterwards.
	Facts *Facts
}

// Evidence is the record of one saved piece of evidence.
type Evidence struct {
	Number     int64
	Kind       EvidenceKind
	Action     int64
	File       string // the name in the evidence folder
	SHA256     string
	Size       int64
	Incomplete bool
	Sensitive  bool
	Type       string // what it is, as its sender said, if it is not text
	CreatedAt  time.Time

	DeletedAt time.Time // zero unless the content was deleted
	DeletedBy string
	Reason    string
}

// ID is the number people see, such as E-014.
func (e Evidence) ID() string { return evidenceID(e.Number) }

func evidenceID(n int64) string { return fmt.Sprintf("E-%03d", n) }

// AddEvidence records a file that is already saved. Use package evidence, which
// writes the file as well.
func (c *Case) AddEvidence(ctx context.Context, actor string, n NewEvidence, file, sha256 string, size int64) (Evidence, error) {
	e := Evidence{
		Kind: n.Kind, Action: n.Action, File: file, SHA256: sha256, Size: size, Incomplete: n.Incomplete, Sensitive: n.Sensitive, Type: n.Type,
	}
	err := c.Tx(ctx, func(tx *Tx) (err error) {
		if e.Number, err = tx.Next("E"); err != nil {
			return err
		}
		e.CreatedAt = tx.now.UTC().Truncate(time.Millisecond)
		var action any
		if n.Action != 0 {
			action = n.Action
		}
		id, err := tx.insert(`INSERT INTO evidence (number, action, kind, file, sha256, size, incomplete, sensitive, type, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, e.Number, action, e.Kind, file, sha256, size, e.Incomplete, e.Sensitive, e.Type, tx.now.UnixMilli())
		if err != nil {
			return err
		}
		if n.SearchText != "" {
			if _, err := tx.exec("INSERT INTO search (kind, record, text) VALUES ('evidence', ?, ?)", e.ID(), n.SearchText); err != nil {
				return err
			}
		}
		if n.Facts != nil {
			if err := tx.record(id, e.ID(), *n.Facts); err != nil {
				return err
			}
		}
		return tx.Log(actor, "evidence_saved", map[string]any{"evidence": e.ID(), "sha256": sha256, "size": size, "incomplete": e.Incomplete})
	})
	return e, err
}

const evidenceColumns = `number, kind, coalesce(action, 0), file, sha256, size, incomplete, sensitive, type, created_at,
	coalesce(deleted_at, 0), coalesce(deleted_by, ''), coalesce(reason, '')`

func scanEvidence(scan func(...any) error) (Evidence, error) {
	var e Evidence
	var created, deleted int64
	err := scan(&e.Number, &e.Kind, &e.Action, &e.File, &e.SHA256, &e.Size, &e.Incomplete, &e.Sensitive, &e.Type, &created, &deleted, &e.DeletedBy, &e.Reason)
	e.CreatedAt = time.UnixMilli(created).UTC()
	if deleted != 0 {
		e.DeletedAt = time.UnixMilli(deleted).UTC()
	}
	return e, err
}

// Evidence returns one record.
func (c *Case) Evidence(ctx context.Context, number int64) (Evidence, error) {
	e, err := scanEvidence(c.db.QueryRowContext(ctx, "SELECT "+evidenceColumns+" FROM evidence WHERE number = ?", number).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, fmt.Errorf("there is no %s", evidenceID(number))
	}
	return e, err
}

// JobOf is the job that made a piece of evidence, or 0.
func (c *Case) JobOf(ctx context.Context, number int64) (job int64, err error) {
	err = c.db.QueryRowContext(ctx, "SELECT coalesce((SELECT a.job FROM evidence e JOIN actions a ON a.id = e.action WHERE e.number = ?), 0)", number).Scan(&job)
	return job, err
}

// DeletedEvidence lists the records whose content was deleted.
func (c *Case) DeletedEvidence(ctx context.Context) ([]Evidence, error) {
	rows, err := c.db.QueryContext(ctx, "SELECT "+evidenceColumns+" FROM evidence WHERE deleted_at IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		e, err := scanEvidence(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteEvidence marks the content as deleted and removes everything copied
// from it, including old copies of the database. Package evidence removes the
// file. Only a person may do this.
func (c *Case) DeleteEvidence(ctx context.Context, number int64, who, reason string) error {
	if who == "agent" || who == "" {
		return errors.New("only a person can delete evidence")
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New("say why this evidence is being deleted")
	}
	err := c.Tx(ctx, func(tx *Tx) error {
		var id int64
		var deleted bool
		err := tx.tx.QueryRowContext(ctx, "SELECT id, deleted_at IS NOT NULL FROM evidence WHERE number = ?", number).Scan(&id, &deleted)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("there is no %s", evidenceID(number))
		} else if err != nil {
			return err
		}
		if deleted {
			return ErrDeleted
		}
		now := tx.now.UnixMilli()
		for _, s := range []struct {
			query string
			args  []any
		}{
			{"UPDATE evidence SET deleted_at = ?, deleted_by = ?, reason = ? WHERE id = ?", []any{now, who, reason, id}},
			{"DELETE FROM search WHERE kind = 'evidence' AND record = ?", []any{evidenceID(number)}},
			{`UPDATE tool_calls SET result = '[deleted]' WHERE id IN (SELECT tool_call FROM tool_call_evidence WHERE evidence = ?1)
				OR action = (SELECT action FROM evidence WHERE id = ?1)`, []any{id}},
			// Facts that came only from this evidence go. What a person decided stays.
			{"DELETE FROM service_observations WHERE evidence = ?", []any{id}},
			{"DELETE FROM services WHERE NOT EXISTS (SELECT 1 FROM service_observations o WHERE o.service = services.id)", nil},
			{"DELETE FROM associations WHERE evidence = ? AND state = 'pending'", []any{id}},
			{"DELETE FROM web_pages WHERE evidence = ?", []any{id}},
			{"DELETE FROM leads WHERE evidence = ?", []any{id}},
			{"DELETE FROM graph_links WHERE evidence = ?", []any{id}},
			{`INSERT INTO finding_revisions (finding, change, who, at) SELECT f.id, ?, 'rogue', ? FROM findings f
				JOIN finding_evidence e ON e.finding = f.id WHERE e.evidence = ? AND f.state <> 'needs_review'`,
				[]any{"back to needs review, because " + evidenceID(number) + " was deleted", now, id}},
			{"UPDATE findings SET state = 'needs_review' WHERE id IN (SELECT finding FROM finding_evidence WHERE evidence = ?)", []any{id}},
		} {
			if _, err := tx.exec(s.query, s.args...); err != nil {
				return err
			}
		}
		return tx.Log(who, "evidence_deleted", map[string]any{"evidence": evidenceID(number), "reason": reason})
	})
	if err != nil {
		return err
	}
	return c.forget(ctx)
}

// forget removes deleted text from the files around the database: the
// write-ahead log, and copies made before an update.
func (c *Case) forget(ctx context.Context) error {
	var busy, logged, moved int
	err := c.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved)
	if err == nil && busy != 0 {
		err = errors.New("the database was busy, so a deleted copy may remain until Rogue closes")
	}
	old, globErr := filepath.Glob(c.internal("backups", "case-v*.sqlite"))
	errs := []error{err, globErr}
	for _, f := range old {
		errs = append(errs, os.Remove(f))
	}
	return errors.Join(errs...)
}

// Hit is one search result.
type Hit struct{ Kind, Record string }

// Search finds records holding words that start with each word given.
func (c *Case) Search(ctx context.Context, text string) ([]Hit, error) {
	var words []string
	for w := range strings.FieldsSeq(text) {
		if strings.ContainsFunc(w, func(r rune) bool {
			return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 127
		}) {
			// Quoted, so that no character has a special meaning.
			words = append(words, `"`+strings.ReplaceAll(w, `"`, `""`)+`"*`)
		}
	}
	if len(words) == 0 {
		return nil, nil
	}
	rows, err := c.db.QueryContext(ctx, "SELECT kind, record FROM search WHERE text MATCH ? ORDER BY rank LIMIT 200", strings.Join(words, " "))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Hit
	for rows.Next() {
		var h Hit
		if err := rows.Scan(&h.Kind, &h.Record); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
