package app

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/export"
	"github.com/xkaper001/rogue/internal/scope"
)

// Block is one piece of a report, ready to draw.
type Block = export.Block

// The kinds of block.
const (
	TitleBlock   = export.Title
	HeadingBlock = export.Heading
	SmallerBlock = export.Smaller
	TextBlock    = export.Text
	ListBlock    = export.List
	TableBlock   = export.Table
	FactsBlock   = export.Facts
	WarningBlock = export.Warning

	// WrittenBlock is a section as somebody wrote it. It is only for the
	// preview: no export knows it.
	WrittenBlock export.Kind = -1
)

const longDay = "2 January 2006"

// written keeps a section in one piece, as it is.
func written(text string) export.Doc { return export.Doc{{Kind: WrittenBlock, Text: text}} }

// doc puts together what a person wrote and what Rogue knows. prose turns a
// section that somebody wrote into blocks.
func (f reportFacts) doc(t ReportText, clean func(string) string, prose func(string) export.Doc) export.Doc {
	if clean == nil {
		clean = func(s string) string { return s }
	}
	about := f.now.Local().Format(longDay)
	if t.For != "" {
		about = "Prepared for " + clean(t.For) + ", " + about
	}
	d := export.Doc{{Kind: export.Title, Text: clean(cmp.Or(t.Title, "Security test: "+f.name))}, {Kind: export.Text, Text: about}}
	if f.broken != "" {
		d = append(d, export.Block{Kind: export.Warning, Text: "The log of this workspace was changed after it was written (" + f.broken + "). It can no longer prove who did what, and when."})
	}
	section := func(n int, text string) {
		d = append(d, export.Block{Kind: export.Heading, Text: ReportSections[n]})
		if strings.TrimSpace(text) == "" {
			if n != 1 && n != 2 { // what is added says enough
				d = append(d, export.Block{Kind: export.Text, Text: "Nothing was written here."})
			}
			return
		}
		d = append(d, prose(clean(text))...)
	}
	section(0, t.Summary)
	section(1, t.Method)
	d = append(d, f.scopeBlocks(clean)...)
	section(2, t.Findings)
	d = append(d, f.findingBlocks(t, clean)...)
	section(3, t.Well)
	return append(d, f.evidenceBlocks(t, clean)...)
}

// permission says who gave it, for someone who does not know Rogue.
func (f reportFacts) permission() string {
	switch f.scope.Terms.Permission {
	case scope.OwnLab:
		return "The owner of the lab, who did the test"
	case scope.Training:
		return "The training platform"
	case scope.Client:
		return "The client"
	}
	return "Nobody is on record"
}

func (f reportFacts) dates() string {
	if f.from.IsZero() {
		return "No test is on record"
	}
	a, b := f.from.Local().Format(longDay), f.to.Local().Format(longDay)
	if a == b {
		return a
	}
	return a + " to " + b
}

func (f reportFacts) scopeBlocks(clean func(string) string) export.Doc {
	facts := [][]string{{"Permission", f.permission()}}
	if f.scope.Reference != "" {
		facts = append(facts, []string{"Reference", clean(f.scope.Reference)})
	}
	facts = append(facts, []string{"Tested", f.dates()}, []string{"Allowed", WhenText(f.scope.Terms)})
	d := export.Doc{{Kind: export.Facts, Rows: facts}}
	if len(f.scope.Entries) == 0 {
		return append(d, export.Block{Kind: export.Text, Text: "No scope is on record."})
	}
	var rows [][]string
	for _, e := range f.scope.Entries {
		covers := Covers(e)
		if e.Rule == scope.Exclude {
			covers = "must not be touched"
		}
		rows = append(rows, []string{clean(e.Value), covers})
	}
	return append(d, export.Block{Kind: export.Table, Head: []string{"Scope", "What it covers"}, Rows: rows})
}

// reportState is how a finding is called in the report.
func reportState(x Finding) string {
	if stateValues[x.State] == casefile.Fixed {
		return "fixed"
	}
	return "open"
}

func (f reportFacts) findingBlocks(t ReportText, clean func(string) string) (d export.Doc) {
	add := func(k export.Kind, text string) { d = append(d, export.Block{Kind: k, Text: text}) }
	var rows [][]string
	for _, x := range f.in {
		rows = append(rows, []string{x.ID, clean(x.Title), x.Severity, reportState(x)})
	}
	if len(rows) == 0 {
		add(export.Text, "No finding was confirmed.")
	} else {
		d = append(d, export.Block{Kind: export.Table, Head: []string{"Finding", "What we found", "Severity", "Status"}, Rows: rows})
	}
	if len(f.out) > 0 {
		add(export.Text, "Left out, because nobody has confirmed "+plural(len(f.out), "it", "them")+" yet: "+ids(f.out)+".")
	}
	for _, x := range f.in {
		add(export.Smaller, x.ID+" "+clean(x.Title))
		facts := [][]string{{"Severity", x.Severity}, {"Status", reportState(x)}}
		if x.Host != "" {
			facts = append(facts, []string{"Where", clean(x.Where())})
		}
		var proof []string
		for _, n := range x.Evidence {
			id := EvidenceID(n)
			if !f.all[id].DeletedAt.IsZero() {
				id += " (deleted)"
			}
			proof = append(proof, id)
		}
		d = append(d, export.Block{Kind: export.Facts, Rows: append(facts, []string{"Evidence", strings.Join(proof, ", ")})})
		d = append(d, export.Prose(clean(x.Summary))...)
		for _, more := range [][2]string{{"What we are not sure of: ", x.Uncertain}, {"What to do: ", x.Fix}} {
			if strings.TrimSpace(more[1]) != "" {
				d = append(d, export.Prose(more[0]+clean(more[1]))...)
			}
		}
	}
	paths, _ := f.paths(t)
	for i, p := range paths {
		if i == 0 {
			add(export.Smaller, "How it is connected")
		}
		add(export.Text, clean(p.Text))
		list := export.Block{Kind: export.List}
		for _, s := range p.Steps {
			list.Rows = append(list.Rows, []string{clean(s)})
		}
		d = append(d, list)
	}
	return d
}

func (f reportFacts) evidenceBlocks(t ReportText, clean func(string) string) export.Doc {
	d := export.Doc{{Kind: export.Heading, Text: ReportSections[4]}}
	var rows [][]string
	for _, e := range f.evidence(t) {
		v := evidenceView(e, "")
		about := v.Title
		if v.Command != "" {
			about += ": " + clean(v.Command)
		}
		if v.Deleted {
			about += " (the content was deleted on " + v.DeletedOn + ")"
		} else if v.Incomplete {
			about += " (incomplete)"
		}
		rows = append(rows, []string{v.ID, about, e.CreatedAt.Local().Format("2 Jan 2006 15:04"), e.SHA256})
	}
	if len(rows) == 0 {
		d = append(d, export.Block{Kind: export.Text, Text: "There is no evidence to list."})
	} else {
		d = append(d, export.Block{Kind: export.Table, Head: []string{"Evidence", "What it is", "Saved", "SHA-256 of the original"}, Rows: rows})
	}
	return append(d, export.Block{Kind: export.Facts, Rows: [][]string{{"Log", f.logLine()}}})
}

// logLine is what every report and export says about the log.
func (f reportFacts) logLine() string {
	if f.broken != "" {
		return "CHANGED after it was written: " + f.broken
	}
	return f.head + " (latest hash on " + f.now.Local().Format("2 Jan 2006 15:04 MST") + ")"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func ids(list []Finding) string {
	var out []string
	for _, f := range list {
		out = append(out, f.ID)
	}
	return listed(out)
}

// listed joins words the way people do.
func listed(words []string) string {
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// check lists what to look at before the report goes out.
func (r *Report) check() []ReportCheck {
	var out []ReportCheck
	add := func(ok bool, good, bad, more string) {
		if ok {
			out = append(out, ReportCheck{OK: true, What: good})
		} else {
			out = append(out, ReportCheck{What: bad, More: more})
		}
	}
	f := r.facts
	if f.broken != "" {
		out = append(out, ReportCheck{Serious: true, What: "The log was changed", More: "The report says so, because the log can no longer prove who did what: " + f.broken})
	}
	var bare []string
	for _, x := range f.in {
		if !slices.ContainsFunc(x.Evidence, func(n int64) bool { e, ok := f.all[EvidenceID(n)]; return ok && e.DeletedAt.IsZero() }) {
			bare = append(bare, x.ID)
		}
	}
	if len(f.in) == 0 {
		add(false, "", "No finding is in it", "Only findings that you confirmed go in.")
	} else {
		add(len(bare) == 0, "Every finding has evidence", plural(len(bare), "A finding has", "Findings have")+" no evidence left", listed(bare))
	}
	switch p := f.scope.Terms.Permission; {
	case p == "" || p == scope.NoPermission || len(f.scope.Entries) == 0:
		add(false, "", "Nobody's permission is on record", "Say in the scope who allowed the test, and what it covers.")
	default:
		add(!f.from.IsZero(), "Scope and dates are included", "There are no dates", "Nothing was tested or imported yet.")
	}
	if n := len(f.out); n > 0 {
		add(false, "", strconv.Itoa(n)+plural(n, " item is", " items are")+" left out", ids(f.out)+" still "+plural(n, "needs", "need")+" review")
	}
	if _, n := f.paths(r.Text); n > 0 {
		add(false, "", strconv.Itoa(n)+plural(n, " path is", " paths are")+" left out", "Something on it is not confirmed, or must not be touched.")
	}
	var empty []string
	for i, name := range ReportSections {
		if s := ReportSection(&r.Text, i); i != 2 && s != nil && strings.TrimSpace(*s) == "" {
			empty = append(empty, name)
		}
	}
	add(len(empty) == 0, "Every section is written", strconv.Itoa(len(empty))+plural(len(empty), " section is", " sections are")+" empty", listed(empty))
	if last := r.Last(); last != nil {
		if c := last.Since(); c != "" {
			add(false, "", "Findings changed since version "+strconv.FormatInt(last.Number, 10), c)
		}
	}
	return out
}

// Since says how the findings changed after a version was saved, or "".
func (v ReportVersion) Since() string {
	var out []string
	for _, x := range []struct {
		list []string
		what string
	}{{v.Changed, "changed"}, {v.Added, "new"}, {v.Gone, "no longer in it"}} {
		if len(x.list) > 0 {
			out = append(out, listed(x.list)+" "+x.what)
		}
	}
	return strings.Join(out, ", ")
}

// Filled is 0 if a section has nothing in it. For what fills itself in it is how
// many things there are.
func (r *Report) Filled(n int) int {
	switch n {
	case 2:
		return len(r.Findings)
	case 4:
		return r.Evidence
	}
	return len(strings.TrimSpace(*ReportSection(&r.Text, n)))
}

// Added is what Rogue puts below the words of a section.
func (r *Report) Added(t ReportText, section int) export.Doc {
	same := func(s string) string { return s }
	switch section {
	case 1:
		return r.facts.scopeBlocks(same)
	case 2:
		return r.facts.findingBlocks(t, same)
	case 4:
		return r.facts.evidenceBlocks(t, same)[1:]
	}
	return nil
}
