package casefile

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ReportText is what somebody writes in a report. Rogue fills in the rest from
// the case each time: the scope, the findings and the list of evidence.
type ReportText struct {
	Title    string       `json:"title,omitempty"`
	For      string       `json:"for,omitempty"` // who gets it
	Summary  string       `json:"summary,omitempty"`
	Method   string       `json:"method,omitempty"`
	Findings string       `json:"findings,omitempty"` // before the table
	Well     string       `json:"well,omitempty"`
	Paths    []ReportPath `json:"paths,omitempty"`
}

// ReportPath is a way through the graph that somebody added to the report.
type ReportPath struct {
	Text     string   `json:"text"`
	Steps    []string `json:"steps"`
	Findings []int64  `json:"findings,omitempty"` // it is left out until all of these are confirmed
	Evidence []int64  `json:"evidence,omitempty"`
}

// MostReport is the size of one section, in bytes.
const MostReport = 64 << 10

// CheckText refuses text that is too long or holds something other than plain
// text. An editor may have written anything.
func CheckText(name, s string) error {
	switch {
	case len(s) > MostReport:
		return fmt.Errorf("%s is longer than %d KB", name, MostReport>>10)
	case !utf8.ValidString(s):
		return fmt.Errorf("%s is not plain text", name)
	}
	for _, r := range s {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return fmt.Errorf("%s holds a hidden character (U+%04X)", name, r)
		}
	}
	return nil
}

func (t ReportText) check() error {
	for name, s := range map[string]string{"the summary": t.Summary, "scope and method": t.Method, "the text about the findings": t.Findings, "what went well": t.Well} {
		if err := CheckText(name, s); err != nil {
			return err
		}
	}
	for name, s := range map[string]string{"the title": t.Title, "who it is for": t.For} {
		if err := CheckText(name, s); err != nil {
			return err
		}
		if len(s) > 200 || strings.ContainsAny(s, "\n\t") {
			return fmt.Errorf("%s must be one short line", name)
		}
	}
	for _, p := range t.Paths {
		if err := CheckText("a path", p.Text+strings.Join(p.Steps, "\n")); err != nil {
			return err
		}
	}
	return nil
}

// Empty reports whether nobody wrote anything.
func (t ReportText) Empty() bool {
	return t.Title+t.For+t.Summary+t.Method+t.Findings+t.Well == "" && len(t.Paths) == 0
}

// ReportVersion is a saved version of the report.
type ReportVersion struct {
	Number   int64 // counts from 1
	Who      string
	At       time.Time
	Text     ReportText
	Findings map[int64]bool // the findings that were in it, and whether each has changed since
}

// SaveReportDraft keeps what a person is writing. An empty text removes it.
func (c *Case) SaveReportDraft(ctx context.Context, t ReportText) error {
	if err := t.check(); err != nil {
		return err
	}
	return c.Tx(ctx, func(tx *Tx) error { return tx.saveReportDraft(t) })
}

func (t *Tx) saveReportDraft(text ReportText) error {
	if text.Empty() {
		_, err := t.exec("DELETE FROM report_draft")
		return err
	}
	b, err := json.Marshal(text)
	if err != nil {
		return err
	}
	_, err = t.exec("INSERT OR REPLACE INTO report_draft (id, text, saved_at) VALUES (1, ?, ?)", string(b), t.now.UnixMilli())
	return err
}

// ReportDraft returns what a person is writing. ok is false if there is nothing
// that is not in a saved version.
func (c *Case) ReportDraft(ctx context.Context) (t ReportText, at time.Time, ok bool, err error) {
	var text string
	var ms int64
	err = c.db.QueryRowContext(ctx, "SELECT text, saved_at FROM report_draft").Scan(&text, &ms)
	if errors.Is(err, sql.ErrNoRows) {
		return t, at, false, nil
	} else if err != nil {
		return t, at, false, err
	}
	return t, when(ms), true, json.Unmarshal([]byte(text), &t)
}

// SaveReport saves a new version. It never changes an older one. A version that
// the agent wrote is marked, and leaves the draft of a person as it is.
func (c *Case) SaveReport(ctx context.Context, who string, t ReportText) (number int64, err error) {
	if who != "operator" && who != "agent" {
		return 0, errPersonOnly
	}
	if t.Empty() {
		return 0, errors.New("there is nothing in the report yet")
	}
	if err := t.check(); err != nil {
		return 0, err
	}
	b, err := json.Marshal(t)
	if err != nil {
		return 0, err
	}
	err = c.Tx(ctx, func(tx *Tx) error {
		// One workspace has one report.
		if _, err := tx.exec("INSERT INTO reports (id, number, title) VALUES (1, 1, '') ON CONFLICT DO NOTHING"); err != nil {
			return err
		}
		id, err := tx.insert("INSERT INTO report_revisions (report, text, saved_at, who) VALUES (1, ?, ?, ?)", string(b), tx.now.UnixMilli(), who)
		if err != nil {
			return err
		}
		if _, err := tx.exec(`INSERT INTO report_findings (report_revision, finding, finding_revision)
			SELECT ?, f.id, (SELECT max(r.id) FROM finding_revisions r WHERE r.finding = f.id) FROM findings f WHERE `+inReport, id); err != nil {
			return err
		}
		if err := tx.tx.QueryRowContext(ctx, "SELECT count(*) FROM report_revisions").Scan(&number); err != nil {
			return err
		}
		if who == "operator" {
			if _, err := tx.exec("DELETE FROM report_draft"); err != nil {
				return err
			}
			if _, err := tx.exec("UPDATE reports SET title = ? WHERE id = 1", t.Title); err != nil {
				return err
			}
		}
		return tx.Log(who, "report_saved", map[string]any{"version": number})
	})
	return number, err
}

// inReport picks the findings that belong in a report.
const inReport = "f.state IN ('confirmed', 'fixed') AND NOT f.discarded"

// Reports lists the versions, newest first.
func (c *Case) Reports(ctx context.Context) ([]ReportVersion, error) {
	out, err := query(ctx, c, `SELECT row_number() OVER (ORDER BY v.id), v.who, v.saved_at, v.text, (SELECT json_group_object(f.number,
			json(CASE WHEN coalesce(l.finding_revision, 0) = coalesce((SELECT max(r.id) FROM finding_revisions r WHERE r.finding = f.id), 0) THEN 'false' ELSE 'true' END))
			FROM report_findings l JOIN findings f ON f.id = l.finding WHERE l.report_revision = v.id)
		FROM report_revisions v ORDER BY v.id DESC`, nil,
		func(scan func(...any) error, v *ReportVersion) error {
			var at int64
			var text, findings string
			if err := scan(&v.Number, &v.Who, &at, &text, &findings); err != nil {
				return err
			}
			v.At = when(at)
			return errors.Join(json.Unmarshal([]byte(text), &v.Text), json.Unmarshal([]byte(findings), &v.Findings))
		})
	return out, err
}
