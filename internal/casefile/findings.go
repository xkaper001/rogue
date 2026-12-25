package casefile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// FindingState is how far a finding has got.
type FindingState string

// The states.
const (
	NeedsReview FindingState = "needs_review"
	Confirmed   FindingState = "confirmed"
	Fixed       FindingState = "fixed"
)

// Severities are the values a finding may have, lowest first.
var Severities = []string{"info", "low", "medium", "high"}

// FindingText is what a person or the agent writes.
type FindingText struct {
	Title     string
	Summary   string
	Severity  string
	Uncertain string
	Fix       string
	Host      string // empty if it is about nothing in particular
	Port      int    // 0 for the whole host
	Protocol  string
	Evidence  []int64
}

// Finding is a saved finding.
type Finding struct {
	Number int64
	FindingText
	WrittenBy string
	State     FindingState
	Discarded bool
	Changes   []FindingChange // oldest first
}

// FindingChange is one line of a finding's history.
type FindingChange struct {
	What, Who string
	At        time.Time
}

// ID is the number people see, such as F-005.
func (f Finding) ID() string { return findingID(f.Number) }

func findingID(n int64) string { return fmt.Sprintf("F-%03d", n) }

func (f FindingText) check() error {
	switch {
	case strings.TrimSpace(f.Title) == "":
		return errors.New("the finding needs a title")
	case !slices.Contains(Severities, f.Severity):
		return errors.New("the severity must be info, low, medium or high")
	case len(f.Evidence) == 0:
		return errors.New("choose at least one piece of evidence")
	}
	return nil
}

// AddFinding saves a new finding, which always starts in needs review.
func (c *Case) AddFinding(ctx context.Context, who string, f FindingText) (number int64, err error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		if number, err = tx.Next("F"); err != nil {
			return err
		}
		id, err := tx.insert(`INSERT INTO findings (number, written_by, title, severity, scope_revision)
			VALUES (?, ?, '', ?, (SELECT id FROM scope_revisions ORDER BY number DESC LIMIT 1))`, number, who, f.Severity)
		if err != nil {
			return err
		}
		return errors.Join(tx.writeFinding(id, number, f), tx.changeFinding(id, number, who, "written"))
	})
	return number, err
}

func (t *Tx) writeFinding(id, number int64, f FindingText) error {
	var asset, service any
	if f.Host != "" {
		var n int64
		err := t.tx.QueryRowContext(t.ctx, "SELECT id FROM assets WHERE value = ? ORDER BY id LIMIT 1", f.Host).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("nothing called %s was seen yet", f.Host)
		} else if err != nil {
			return err
		}
		asset = n
		if f.Port != 0 {
			err := t.tx.QueryRowContext(t.ctx, "SELECT id FROM services WHERE asset = ? AND port = ? AND protocol = ?", n, f.Port, f.Protocol).Scan(&n)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("port %d/%s of %s was not seen yet", f.Port, f.Protocol, f.Host)
			} else if err != nil {
				return err
			}
			service = n
		}
	}
	if _, err := t.exec("UPDATE findings SET title = ?, summary = ?, severity = ?, uncertain = ?, fix = ?, asset = ?, service = ? WHERE id = ?",
		f.Title, f.Summary, f.Severity, f.Uncertain, f.Fix, asset, service, id); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM finding_evidence WHERE finding = ?", id); err != nil {
		return err
	}
	for _, n := range f.Evidence {
		if err := t.linkEvidence(id, n); err != nil {
			return err
		}
	}
	if _, err := t.exec("DELETE FROM search WHERE kind = 'finding' AND record = ?", findingID(number)); err != nil {
		return err
	}
	_, err := t.exec("INSERT INTO search (kind, record, text) VALUES ('finding', ?, ?)", findingID(number),
		strings.Join([]string{findingID(number), f.Title, f.Summary, f.Severity, f.Host}, "\n"))
	return err
}

func (t *Tx) linkEvidence(finding, evidence int64) error {
	r, err := t.exec("INSERT OR IGNORE INTO finding_evidence (finding, evidence) SELECT ?, id FROM evidence WHERE number = ? AND deleted_at IS NULL", finding, evidence)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, fmt.Errorf("%s cannot be used as evidence", evidenceID(evidence)))
	}
	return nil
}

// changeFinding adds a line to the history. The log holds no text of a finding,
// because it is kept forever.
func (t *Tx) changeFinding(id, number int64, who, what string) error {
	if _, err := t.exec("INSERT INTO finding_revisions (finding, change, who, at) VALUES (?, ?, ?, ?)", id, what, who, t.now.UnixMilli()); err != nil {
		return err
	}
	return t.Log(who, "finding_changed", map[string]any{"finding": findingID(number), "change": what})
}

// finding reads the row an edit is about.
func (t *Tx) finding(number int64) (id int64, state FindingState, discarded bool, err error) {
	err = t.tx.QueryRowContext(t.ctx, "SELECT id, state, discarded FROM findings WHERE number = ?", number).Scan(&id, &state, &discarded)
	if errors.Is(err, sql.ErrNoRows) {
		err = fmt.Errorf("there is no %s", findingID(number))
	}
	return id, state, discarded, err
}

// EditFinding replaces the text of a finding. If its evidence changes, someone
// has to review it again.
func (c *Case) EditFinding(ctx context.Context, who string, number int64, f FindingText) error {
	if err := f.check(); err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error {
		id, state, _, err := tx.finding(number)
		if err != nil {
			return err
		}
		before, err := tx.evidenceOf(id)
		if err != nil {
			return err
		}
		if err := errors.Join(tx.writeFinding(id, number, f), tx.changeFinding(id, number, who, "edited")); err != nil {
			return err
		}
		after, err := tx.evidenceOf(id)
		if err != nil || state == NeedsReview || slices.Equal(before, after) {
			return err
		}
		if _, err := tx.exec("UPDATE findings SET state = 'needs_review' WHERE id = ?", id); err != nil {
			return err
		}
		return tx.changeFinding(id, number, "rogue", "back to needs review, because its evidence changed")
	})
}

func (t *Tx) evidenceOf(finding int64) ([]int64, error) {
	rows, err := t.tx.QueryContext(t.ctx, "SELECT evidence FROM finding_evidence WHERE finding = ? ORDER BY evidence", finding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// MoveFinding changes the state. Only a person may. Fixed needs evidence from a
// check made after the finding was confirmed.
func (c *Case) MoveFinding(ctx context.Context, who string, number int64, to FindingState, newEvidence int64) error {
	if who == "agent" || who == "" {
		return errors.New("only a person can say that a finding is confirmed or fixed")
	}
	return c.Tx(ctx, func(tx *Tx) error {
		id, from, discarded, err := tx.finding(number)
		if err != nil {
			return err
		}
		if discarded {
			return errors.New("this finding was discarded. Take it back first")
		}
		if from == to {
			return nil
		}
		what := string(to)
		switch {
		case to == NeedsReview:
			what = "back to needs review"
		case to == Confirmed && from == NeedsReview:
			var usable int
			if err := tx.tx.QueryRowContext(ctx, `SELECT count(*) FROM finding_evidence x JOIN evidence e ON e.id = x.evidence
				WHERE x.finding = ? AND e.deleted_at IS NULL`, id).Scan(&usable); err != nil {
				return err
			}
			if usable == 0 {
				return errors.New("its evidence was deleted, so there is nothing to confirm it with")
			}
		case to == Fixed && from == Confirmed:
			if err := tx.newCheck(id, newEvidence); err != nil {
				return err
			}
			what = "fixed, shown by " + evidenceID(newEvidence)
		default:
			return errors.New("a finding goes from needs review to confirmed, and from confirmed to fixed")
		}
		if _, err := tx.exec("UPDATE findings SET state = ? WHERE id = ?", to, id); err != nil {
			return err
		}
		return tx.changeFinding(id, number, who, what)
	})
}

// newCheck links the evidence that shows a fix.
func (t *Tx) newCheck(finding, evidence int64) error {
	if evidence == 0 {
		return errors.New("choose the new check that shows it is gone")
	}
	var confirmed, made int64
	err := t.tx.QueryRowContext(t.ctx, "SELECT coalesce(max(at), 0) FROM finding_revisions WHERE finding = ? AND change = 'confirmed'", finding).Scan(&confirmed)
	if err != nil {
		return err
	}
	err = t.tx.QueryRowContext(t.ctx, "SELECT created_at FROM evidence WHERE number = ? AND deleted_at IS NULL", evidence).Scan(&made)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%s cannot be used as evidence", evidenceID(evidence))
	} else if err != nil {
		return err
	}
	if made <= confirmed {
		return fmt.Errorf("%s was made before this was confirmed, so it cannot show that it is gone", evidenceID(evidence))
	}
	return t.linkEvidence(finding, evidence)
}

// DiscardFinding takes a finding off the board, or puts it back. It is kept, so
// that the agent does not suggest it again.
func (c *Case) DiscardFinding(ctx context.Context, who string, number int64, discard bool) error {
	if who == "agent" || who == "" {
		return errors.New("only a person can discard a finding")
	}
	return c.Tx(ctx, func(tx *Tx) error {
		id, _, was, err := tx.finding(number)
		if err != nil || was == discard {
			return err
		}
		if _, err := tx.exec("UPDATE findings SET discarded = ? WHERE id = ?", discard, id); err != nil {
			return err
		}
		what := "taken back"
		if discard {
			what = "discarded"
		}
		return tx.changeFinding(id, number, who, what)
	})
}

// Findings lists every finding, newest first, with the discarded ones.
func (c *Case) Findings(ctx context.Context) ([]Finding, error) {
	return query(ctx, c, `SELECT f.number, f.written_by, f.title, f.summary, f.severity, f.state, f.discarded, f.uncertain, f.fix,
			coalesce(a.value, ''), coalesce(s.port, 0), coalesce(s.protocol, ''),
			(SELECT json_group_array(number) FROM (SELECT e.number FROM finding_evidence x JOIN evidence e ON e.id = x.evidence WHERE x.finding = f.id ORDER BY e.number)),
			(SELECT json_group_array(json_array(change, who, at)) FROM (SELECT change, who, at FROM finding_revisions WHERE finding = f.id ORDER BY id))
		FROM findings f LEFT JOIN assets a ON a.id = f.asset LEFT JOIN services s ON s.id = f.service ORDER BY f.number DESC`, nil,
		func(scan func(...any) error, f *Finding) error {
			var evidence, changes string
			if err := scan(&f.Number, &f.WrittenBy, &f.Title, &f.Summary, &f.Severity, &f.State, &f.Discarded, &f.Uncertain, &f.Fix,
				&f.Host, &f.Port, &f.Protocol, &evidence, &changes); err != nil {
				return err
			}
			var lines [][3]any
			if err := errors.Join(json.Unmarshal([]byte(evidence), &f.Evidence), json.Unmarshal([]byte(changes), &lines)); err != nil {
				return err
			}
			for _, l := range lines {
				what, _ := l[0].(string)
				who, _ := l[1].(string)
				at, _ := l[2].(float64)
				f.Changes = append(f.Changes, FindingChange{what, who, when(int64(at))})
			}
			return nil
		})
}

// FindingDraft returns the answers of an unfinished finding, or "".
func (c *Case) FindingDraft(ctx context.Context) (answers string, err error) {
	err = c.db.QueryRowContext(ctx, "SELECT answers FROM finding_draft").Scan(&answers)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return answers, err
}

// SaveFindingDraft keeps the answers so far as JSON. Empty text removes them.
func (c *Case) SaveFindingDraft(ctx context.Context, answers string) error {
	return c.Tx(ctx, func(tx *Tx) error {
		if answers == "" {
			_, err := tx.exec("DELETE FROM finding_draft")
			return err
		}
		_, err := tx.exec("INSERT OR REPLACE INTO finding_draft (id, answers) VALUES (1, ?)", answers)
		return err
	})
}
