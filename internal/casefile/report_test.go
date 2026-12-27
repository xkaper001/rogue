package casefile

import (
	"strings"
	"testing"
)

func TestReportVersionsAndDraft(t *testing.T) {
	c := newCase(t)
	e := saved(t, c, "f")
	add := func(title string) int64 {
		t.Helper()
		n, err := c.AddFinding(ctx, "operator", FindingText{Title: title, Summary: "s", Severity: "low", Evidence: []int64{e}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	confirmed, open := add("Confirmed"), add("Open")
	if err := c.MoveFinding(ctx, "operator", confirmed, Confirmed, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SaveReport(ctx, "operator", ReportText{}); err == nil {
		t.Error("saved an empty report")
	}
	text := ReportText{Title: "Test of Acme", Summary: "All was well."}
	if err := c.SaveReportDraft(ctx, text); err != nil {
		t.Fatal(err)
	}
	if got, at, ok, err := c.ReportDraft(ctx); err != nil || !ok || at.IsZero() || got.Summary != text.Summary {
		t.Fatalf("%+v, %v, %v", got, ok, err)
	}

	// The agent's version leaves the draft of a person alone.
	if n, err := c.SaveReport(ctx, "agent", ReportText{Summary: "Mine"}); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	if got, _, ok, _ := c.ReportDraft(ctx); !ok || got.Summary != text.Summary {
		t.Errorf("%+v, %v", got, ok)
	}
	if n, err := c.SaveReport(ctx, "operator", text); err != nil || n != 2 {
		t.Fatalf("%d, %v", n, err)
	}
	if _, _, ok, _ := c.ReportDraft(ctx); ok {
		t.Error("the draft stayed after it was saved")
	}
	all, err := c.Reports(ctx)
	if err != nil || len(all) != 2 || all[0].Number != 2 || all[0].Who != "operator" || all[1].Who != "agent" || all[1].Text.Summary != "Mine" {
		t.Fatalf("%+v, %v", all, err)
	}
	if changed, in := all[0].Findings[confirmed]; !in || changed || len(all[0].Findings) != 1 {
		t.Errorf("%+v, not %d", all[0].Findings, open)
	}
	if err := c.EditFinding(ctx, "operator", confirmed, FindingText{Title: "Changed", Summary: "s", Severity: "low", Evidence: []int64{e}}); err != nil {
		t.Fatal(err)
	}
	if all, _ = c.Reports(ctx); !all[0].Findings[confirmed] {
		t.Error("nobody is told that the finding changed")
	}
	if n := count(t, c, "SELECT count(*) FROM log WHERE details LIKE '%was well%' OR details LIKE '%Acme%'"); n != 0 {
		t.Error("the log holds the text of a report")
	}
	if _, err := c.SaveReport(ctx, "somebody", text); err == nil {
		t.Error("somebody unknown saved a report")
	}
}

func TestReportTextIsPlain(t *testing.T) {
	c := newCase(t)
	for name, bad := range map[string]ReportText{
		"too long":    {Summary: strings.Repeat("a", MostReport+1)},
		"not UTF-8":   {Method: "a\xffb"},
		"escape":      {Well: "a\x1b[31mb"},
		"turned":      {Findings: "a\u202eb"},
		"two lines":   {Title: "a\nb"},
		"a long name": {For: strings.Repeat("a", 300)},
		"in a path":   {Paths: []ReportPath{{Text: "a\x00"}}},
	} {
		if err := c.SaveReportDraft(ctx, bad); err == nil {
			t.Errorf("%s: kept as a draft", name)
		}
		if _, err := c.SaveReport(ctx, "operator", bad); err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	if err := c.SaveReportDraft(ctx, ReportText{Summary: "Überall ✓\n\n\t- a\n"}); err != nil {
		t.Error(err)
	}
}
