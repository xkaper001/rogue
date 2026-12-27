package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/xkaper001/rogue/internal/alias"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/export"
	"github.com/xkaper001/rogue/internal/redact"
)

// What can be exported.
const (
	ReportPDF        = "pdf"
	ReportHTML       = "html"
	ReportMarkdown   = "markdown"
	FindingsCSV      = "findings-csv"
	FindingsJSON     = "findings-json"
	FindingsMarkdown = "findings-markdown"
	EvidenceZip      = "evidence"
	EverythingZip    = "everything"
)

// ExportFormat is one thing that can be exported.
type ExportFormat struct {
	ID    string
	Words string // such as "the report as a PDF"
	file  string // the end of its name
}

// ExportFormats lists what can be exported.
var ExportFormats = []ExportFormat{
	{ReportPDF, "the report as a PDF", "report.pdf"},
	{ReportHTML, "the report as a web page", "report.html"},
	{ReportMarkdown, "the report as Markdown", "report.md"},
	{FindingsCSV, "the findings as a table (CSV)", "findings.csv"},
	{FindingsJSON, "the findings as JSON", "findings.json"},
	{FindingsMarkdown, "the findings as Markdown", "findings.md"},
	{EvidenceZip, "the evidence as a zip", "evidence.zip"},
	{EverythingZip, "everything as a zip", "everything.zip"},
}

// ExportWarning is said before passwords and keys may go out.
const ExportWarning = "Every password, key and login that Rogue knows or finds will be readable in the file, for anyone who gets it. The log keeps that you chose this."

// AliasNote is said wherever names can be replaced.
const AliasNote = "Aliases are not a guarantee: a name that is written in an unusual way, or a picture, can still give a machine away."

// Notices are the licences that must come with what writes the PDFs.
func Notices() string { return export.Notices() }

// VisibleJSON makes hidden characters in JSON visible. It stays the same JSON.
func VisibleJSON(b []byte) []byte { return export.VisibleJSON(b) }

// ExportOptions say what to export and what to hide. The zero value hides
// passwords and keys, and keeps names.
type ExportOptions struct {
	What    string // one of the formats
	Secrets bool   // leave passwords and keys readable. Only after a second yes
	Aliases bool   // replace the names of machines and domains
}

// Exported is a file that was written.
type Exported struct {
	Path   string
	SHA256 string
	Notes  []string // what the person must know about it
}

// ErrNoReport means that no person has saved the report yet.
var ErrNoReport = errors.New("save a version of the report first. An export holds the last version that you saved")

func exportFormat(id string) (ExportFormat, bool) {
	for _, f := range ExportFormats {
		if f.ID == id {
			return f, true
		}
	}
	return ExportFormat{}, false
}

func exportWords(id string) string {
	f, _ := exportFormat(id)
	return cmp.Or(f.Words, id)
}

// exporter holds what one export needs.
type exporter struct {
	w     *Workspace
	o     ExportOptions
	r     *Report
	last  *ReportVersion // nil if nobody saved one
	clean func(string) string
	names *alias.Names
	blind []string // credentials that nobody can look for now
}

// Export writes a file to the folder exports of the workspace.
func (w *Workspace) Export(ctx context.Context, o ExportOptions) (*Exported, error) {
	format, ok := exportFormat(o.What)
	if !ok {
		return nil, fmt.Errorf("%q cannot be exported", o.What)
	}
	x, err := w.exporter(ctx, o)
	if err != nil {
		return nil, err
	}
	out, sum := &Exported{}, sha256.New()
	m := x.manifest()
	write := func(to io.Writer) error {
		to = io.MultiWriter(to, sum)
		if o.What == EvidenceZip || o.What == EverythingZip {
			return errors.Join(export.Bundle(to, x.r.facts.now, m, x.files(ctx, m)), x.names.Err())
		}
		b, err := x.one(o.What, x.clean)
		if err == nil {
			_, err = to.Write(b)
		}
		return errors.Join(err, x.names.Err())
	}
	c := w.e.Case()
	out.Path, err = export.Save(filepath.Join(c.Dir(), "exports"), x.name()+"-"+format.file, write, func(name string) error {
		out.SHA256 = hex.EncodeToString(sum.Sum(nil))
		details := map[string]any{"what": o.What, "file": name, "sha256": out.SHA256, "hidden": !o.Secrets, "aliases": o.Aliases}
		if x.last != nil && !strings.HasPrefix(o.What, "findings") && o.What != EvidenceZip {
			details["version"] = x.last.Number
		}
		return c.Exported(ctx, operator, details)
	})
	if err != nil {
		return nil, fmt.Errorf("nothing was exported: %w", err)
	}
	out.Notes = m.Notes
	for _, l := range m.LeftOut {
		out.Notes = append(out.Notes, "Left out: "+l.What+", because "+l.Why+".")
	}
	return out, nil
}

func (w *Workspace) exporter(ctx context.Context, o ExportOptions) (*exporter, error) {
	r, err := w.Report(ctx)
	if err != nil {
		return nil, err
	}
	x := &exporter{w: w, o: o, r: r, last: r.Last()}
	if x.last == nil && (o.What == ReportPDF || o.What == ReportHTML || o.What == ReportMarkdown) {
		return nil, ErrNoReport
	}
	var h *redact.Hider
	if !o.Secrets {
		if h, err = w.e.Hider(ctx, nil); err != nil {
			return nil, err
		}
		if x.blind, err = w.e.Unreadable(ctx); err != nil {
			return nil, err
		}
	}
	known, err := w.e.Known(ctx)
	if err != nil && !errors.Is(err, casefile.ErrNoScope) {
		return nil, err
	}
	if x.names, err = alias.New(ctx, w.e.Case(), known, o.Aliases); err != nil {
		return nil, err
	}
	var mu sync.Mutex // evidence is cleaned side by side
	x.clean = export.Clean(h, func(s string) string {
		mu.Lock()
		defer mu.Unlock()
		return x.names.Replace(ctx, s)
	})
	return x, nil
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// name is how the file starts. The name of a workspace can hold anything, so
// it is cleaned even when passwords may be shown.
func (x *exporter) name() string {
	s := strings.Trim(notInName.ReplaceAllString(strings.ToLower(redact.Secrets(x.clean(x.r.facts.name))), "-"), "-")
	return cmp.Or(strings.Trim(s[:min(len(s), 60)], "-"), "workspace")
}

// hides reports whether a file may differ from the original.
func (x *exporter) hides() bool { return !x.o.Secrets || x.o.Aliases }

func (x *exporter) manifest() *export.Manifest {
	f := x.r.facts
	m := &export.Manifest{
		Workspace: x.clean(f.name), Made: f.now.UTC().Format("2006-01-02T15:04:05Z"), Log: f.logLine(), Hidden: !x.o.Secrets, Aliases: x.o.Aliases,
		Notes: []string{}, Files: []export.Entry{}, Deleted: []export.Missing{}, LeftOut: []export.Missing{},
	}
	note := func(s string) { m.Notes = append(m.Notes, s) }
	left := func(what, why string) { m.LeftOut = append(m.LeftOut, export.Missing{What: what, Why: why}) }
	if x.o.Secrets {
		note("Passwords and keys are NOT hidden.")
	} else {
		note("Passwords and keys are hidden where Rogue recognised them. Read the file before you send it.")
	}
	if len(x.blind) > 0 {
		note("Rogue cannot read the value of " + listed(x.blind) + " now, so it could only hide it where it looks like a password.")
	}
	if x.o.Aliases {
		note("Names of machines and domains are replaced with aliases. " + AliasNote)
	}
	if f.broken != "" {
		note("The log of this workspace was changed after it was written, so it can no longer prove who did what.")
	}
	if x.o.What != EvidenceZip {
		for _, y := range f.out {
			left(y.ID, "nobody has confirmed it yet")
		}
	}
	if x.last == nil {
		if x.o.What == EverythingZip {
			left("the report", "nobody has saved a version of it")
		}
	} else if x.r.Unsaved && x.o.What != EvidenceZip && !strings.HasPrefix(x.o.What, "findings") {
		note("It holds version " + strconv.FormatInt(x.last.Number, 10) + " of the report, without what was written since.")
	}
	return m
}

// one makes a file that is not a zip.
func (x *exporter) one(what string, clean func(string) string) ([]byte, error) {
	f := x.r.facts
	switch what {
	case ReportPDF:
		return export.PDF(x.r.Doc(x.last.Text, clean), f.now)
	case ReportHTML:
		return export.HTML(x.r.Doc(x.last.Text, clean)), nil
	case ReportMarkdown:
		return export.Markdown(x.r.Doc(x.last.Text, clean)), nil
	case FindingsCSV:
		return f.rows(clean).CSV()
	case FindingsJSON:
		return f.rows(clean).JSON()
	}
	d := export.Doc{{Kind: export.Title, Text: "Findings: " + clean(f.name)}, {Kind: export.Text, Text: f.now.Local().Format(longDay)}}
	d = append(d, f.findingBlocks(ReportText{}, clean)...)
	return export.Markdown(append(d, export.Block{Kind: export.Facts, Rows: [][]string{{"Log", f.logLine()}}})), nil
}

func (f reportFacts) rows(clean func(string) string) export.Findings {
	out := export.Findings{Made: f.now.UTC().Format("2006-01-02T15:04:05Z"), Log: f.logLine(), List: []export.Finding{}, LeftOut: []string{}}
	for _, x := range f.out {
		out.LeftOut = append(out.LeftOut, x.ID)
	}
	for _, x := range f.in {
		y := export.Finding{ID: x.ID, Title: clean(x.Title), Severity: x.Severity, Status: reportState(x), Summary: clean(x.Summary), Uncertain: clean(x.Uncertain), Fix: clean(x.Fix), Evidence: []string{}}
		if x.Host != "" {
			y.Where = clean(x.Where())
		}
		for _, n := range x.Evidence {
			id := EvidenceID(n)
			if !f.all[id].DeletedAt.IsZero() {
				id += " (deleted)"
			}
			y.Evidence = append(y.Evidence, id)
		}
		out.List = append(out.List, y)
	}
	return out
}
