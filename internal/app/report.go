package app

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/export"
	"github.com/xkaper001/rogue/internal/scope"
)

// ReportText is what somebody wrote.
type ReportText = casefile.ReportText

// ReportSections are the parts of a report, in order. The last one fills itself in.
var ReportSections = []string{"Summary", "Scope and method", "Findings", "What went well", "Evidence list"}

// ReportSection points to the text of a section, or is nil if nobody writes it.
func ReportSection(t *ReportText, n int) *string {
	return []*string{&t.Summary, &t.Method, &t.Findings, &t.Well, nil}[n]
}

// Report is the report as it is now.
type Report struct {
	Text     ReportText
	Unsaved  bool      // Text is not in a saved version
	At       time.Time // when Text was last kept
	Versions []ReportVersion
	Findings []Finding // the ones that go in, most serious first
	LeftOut  []Finding // the ones that nobody confirmed yet
	Evidence int       // how many pieces the list at the end holds
	Checks   []ReportCheck

	facts reportFacts
}

// ReportVersion is a saved version. Versions are never changed.
type ReportVersion struct {
	Number  int64
	By      string // "you" or "the agent"
	At      time.Time
	Text    ReportText
	Changed []string // findings that changed since
	Added   []string // findings that were confirmed since
	Gone    []string // findings that no longer go in
}

// ReportCheck is one thing to look at before the report goes out.
type ReportCheck struct {
	OK         bool
	Serious    bool // the reader could be misled
	What, More string
}

// Report reads the report, and what Rogue adds to it.
func (w *Workspace) Report(ctx context.Context) (*Report, error) {
	c := w.e.Case()
	facts, err1 := w.reportFacts(ctx)
	saved, err2 := c.Reports(ctx)
	draft, at, unsaved, err3 := c.ReportDraft(ctx)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	r := &Report{Findings: facts.in, LeftOut: facts.out, facts: facts}
	for _, v := range saved {
		r.Versions = append(r.Versions, facts.version(v))
	}
	if last := r.Last(); last != nil {
		r.Text, r.At = last.Text, last.At
	}
	if unsaved {
		r.Text, r.At, r.Unsaved = draft, at, true
	}
	r.Evidence = len(facts.evidence(r.Text))
	r.Checks = r.check()
	return r, nil
}

// Last is the newest version that a person saved, or nil. Only that one can be
// exported: what the agent wrote is a proposal.
func (r *Report) Last() *ReportVersion {
	for i := range r.Versions {
		if r.Versions[i].By == who(operator) {
			return &r.Versions[i]
		}
	}
	return nil
}

func (f reportFacts) version(v casefile.ReportVersion) ReportVersion {
	out := ReportVersion{Number: v.Number, By: who(v.Who), At: v.At, Text: v.Text}
	now := map[int64]bool{}
	for _, x := range f.in {
		now[x.Number] = true
		if changed, was := v.Findings[x.Number]; !was {
			out.Added = append(out.Added, x.ID)
		} else if changed {
			out.Changed = append(out.Changed, x.ID)
		}
	}
	for n := range v.Findings {
		if !now[n] {
			out.Gone = append(out.Gone, casefile.Finding{Number: n}.ID())
		}
	}
	slices.Sort(out.Changed)
	slices.Sort(out.Added)
	slices.Sort(out.Gone)
	return out
}

// KeepReport keeps what a person is writing, so that it survives a crash.
func (w *Workspace) KeepReport(ctx context.Context, t ReportText) error {
	saved, err := w.e.Case().Reports(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(saved, func(v casefile.ReportVersion) bool { return v.Who == operator })
	if i >= 0 && reflect.DeepEqual(saved[i].Text, t) {
		t = ReportText{} // it is in a version already
	}
	return w.e.Case().SaveReportDraft(ctx, t)
}

// SaveReport saves what a person wrote as a new version.
func (w *Workspace) SaveReport(ctx context.Context, t ReportText) (version int64, err error) {
	return w.e.Case().SaveReport(ctx, operator, t)
}

// AddPath puts a way through the graph in the report. It becomes part of what is
// not saved as a version yet.
func (w *Workspace) AddPath(ctx context.Context, r Route) error {
	if !r.Whole() {
		return errors.New("a step of this path has no saved evidence")
	}
	now, err := w.Report(ctx)
	if err != nil {
		return err
	}
	p := casefile.ReportPath{Text: r.Shows}
	for _, s := range r.Steps {
		p.Steps = append(p.Steps, s.Words+" ("+s.How+", "+s.Evidence+").")
		p.Evidence = append(p.Evidence, number(s.Evidence))
	}
	for _, i := range r.Items {
		if i.Finding != 0 {
			p.Findings = append(p.Findings, i.Finding)
		}
	}
	if slices.ContainsFunc(now.Text.Paths, func(o casefile.ReportPath) bool { return slices.Equal(o.Steps, p.Steps) }) {
		return errors.New("this path is in the report already")
	}
	t := now.Text
	t.Paths = append(slices.Clone(t.Paths), p)
	return w.KeepReport(ctx, t)
}

// reportFacts is what Rogue itself puts in a report.
type reportFacts struct {
	name     string
	in, out  []Finding
	all      map[string]casefile.EvidenceLine
	scope    casefile.Revision
	sc       scope.Context
	from, to time.Time // of the first and the last test
	head     string    // the latest hash of the log
	broken   string    // why the log cannot be trusted, or ""
	now      time.Time
}

func (w *Workspace) reportFacts(ctx context.Context) (f reportFacts, err error) {
	c := w.e.Case()
	f.now = time.Now()
	list, err1 := c.EvidenceList(ctx)
	findings, err2 := w.findings(ctx)
	rev, err3 := c.CurrentScope(ctx)
	if errors.Is(err3, casefile.ErrNoScope) {
		err3 = nil
	}
	sc, err4 := w.scopeNow(ctx)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return f, err
	}
	f.name, f.scope, f.sc, f.all = c.Name(), rev, sc, map[string]casefile.EvidenceLine{}
	if f.head, err = c.VerifyLog(ctx); err != nil {
		if ctx.Err() != nil {
			return f, err
		}
		f.broken = err.Error()
	}
	for _, x := range findings {
		switch {
		case x.Discarded:
		case stateValues[x.State] == casefile.NeedsReview:
			f.out = append(f.out, x)
		default:
			f.in = append(f.in, x)
		}
	}
	byNumber := func(a, b Finding) int { return cmp.Compare(a.Number, b.Number) }
	slices.SortFunc(f.out, byNumber)
	slices.SortFunc(f.in, func(a, b Finding) int {
		return cmp.Or(slices.Index(casefile.Severities, b.Severity)-slices.Index(casefile.Severities, a.Severity), byNumber(a, b))
	})
	for _, e := range list {
		f.all[e.ID()] = e
		if e.Kind == casefile.Note {
			continue
		}
		if f.from.IsZero() || e.CreatedAt.Before(f.from) {
			f.from = e.CreatedAt
		}
		if e.CreatedAt.After(f.to) {
			f.to = e.CreatedAt
		}
	}
	return f, nil
}

// evidence is what the findings and the paths rest on, in order.
func (f reportFacts) evidence(t ReportText) (out []casefile.EvidenceLine) {
	var used []int64
	for _, x := range f.in {
		used = append(used, x.Evidence...)
	}
	paths, _ := f.paths(t)
	for _, p := range paths {
		used = append(used, p.Evidence...)
	}
	slices.Sort(used)
	for _, n := range slices.Compact(used) {
		if e, ok := f.all[EvidenceID(n)]; ok {
			out = append(out, e)
		}
	}
	return out
}

// paths are the ones that may go in: everything on the way is allowed, and a
// person confirmed the findings.
func (f reportFacts) paths(t ReportText) (in []casefile.ReportPath, left int) {
	find := f.sc.Finder()
	for _, p := range t.Paths {
		ok := len(find.Find(p.Text+"\n"+strings.Join(p.Steps, "\n"))) == 0
		for _, n := range p.Findings {
			ok = ok && slices.ContainsFunc(f.in, func(x Finding) bool { return x.Number == n })
		}
		if ok {
			in = append(in, p)
		} else {
			left++
		}
	}
	return in, left
}

// Doc writes the whole report. Clean goes over every text that does not come
// from Rogue itself. nil changes nothing.
func (r *Report) Doc(t ReportText, clean func(string) string) export.Doc {
	return r.facts.doc(t, clean, export.Prose)
}

// Preview is the same report with each written section in one piece, to be shown
// as Markdown.
func (r *Report) Preview(t ReportText) export.Doc {
	return r.facts.doc(t, nil, written)
}

// DraftReport lets the agent write a version of its own, which touches nothing
// that a person wrote.
func (w *Workspace) DraftReport(ctx context.Context) (version int64, err error) {
	return w.agent.DraftReport(ctx)
}
