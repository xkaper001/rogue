package casefile

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFindingLife(t *testing.T) {
	c := newCase(t)
	one := saved(t, c, "one")
	if err := c.Record(ctx, one, Facts{Services: []ServiceSeen{{Host: "10.0.0.5", Port: 8080, Protocol: "tcp", State: PortOpen, Product: "Tomcat"}}}); err != nil {
		t.Fatal(err)
	}
	text := FindingText{Title: "Admin page can be reached", Summary: "It opens from outside.", Severity: "medium", Host: "10.0.0.5", Port: 8080, Protocol: "tcp", Evidence: []int64{one}}
	for name, change := range map[string]func(*FindingText){
		"title": func(f *FindingText) { f.Title = " " }, "severity": func(f *FindingText) { f.Severity = "awful" },
		"evidence": func(f *FindingText) { f.Evidence = nil }, "missing evidence": func(f *FindingText) { f.Evidence = []int64{99} },
		"host": func(f *FindingText) { f.Host = "10.9.9.9" }, "port": func(f *FindingText) { f.Port = 1 },
	} {
		bad := text
		change(&bad)
		if _, err := c.AddFinding(ctx, "operator", bad); err == nil {
			t.Errorf("a finding with a bad %s was saved", name)
		}
	}
	n, err := c.AddFinding(ctx, "agent", text)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	get := func() Finding {
		t.Helper()
		all, err := c.Findings(ctx)
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		return all[0]
	}
	f := get()
	if f.ID() != "F-001" || f.State != NeedsReview || f.WrittenBy != "agent" || f.Port != 8080 || !slices.Equal(f.Evidence, []int64{one}) || len(f.Changes) != 1 {
		t.Errorf("%+v", f)
	}
	if hits, err := c.Search(ctx, "admin page"); err != nil || !slices.Contains(hits, Hit{"finding", "F-001"}) {
		t.Error(hits, err)
	}

	move := func(who string, to FindingState, evidence int64, ok bool) {
		t.Helper()
		if err := c.MoveFinding(ctx, who, n, to, evidence); (err == nil) != ok {
			t.Errorf("%s to %s with %d: %v", who, to, evidence, err)
		}
	}
	move("agent", Confirmed, 0, false)
	move("operator", Fixed, one, false)
	move("operator", Confirmed, 0, true)
	if get().State != Confirmed {
		t.Error("not confirmed")
	}
	// Fixed needs a new check.
	move("operator", Fixed, 0, false)
	move("operator", Fixed, one, false)
	time.Sleep(2 * time.Millisecond)
	two := saved(t, c, "two")
	move("agent", Fixed, two, false)
	move("operator", Fixed, two, true)
	if f = get(); f.State != Fixed || !slices.Equal(f.Evidence, []int64{one, two}) {
		t.Errorf("%+v", f)
	}
	move("operator", Confirmed, 0, false)
	move("operator", NeedsReview, 0, true)
	move("operator", Confirmed, 0, true)

	// New words keep the state. Other evidence does not.
	text.Title, text.Evidence = "Better title", []int64{two, one}
	if err := c.EditFinding(ctx, "operator", n, text); err != nil || get().State != Confirmed {
		t.Error(err, get().State)
	}
	text.Evidence = []int64{one}
	if err := c.EditFinding(ctx, "operator", n, text); err != nil || get().State != NeedsReview {
		t.Error(err, get().State)
	}
	if hits, _ := c.Search(ctx, "admin"); len(hits) != 0 {
		t.Error("search still finds the old title", hits)
	}

	if err := c.DiscardFinding(ctx, "agent", n, true); err == nil {
		t.Error("the agent discarded a finding")
	}
	if err := c.DiscardFinding(ctx, "operator", n, true); err != nil || !get().Discarded {
		t.Error(err)
	}
	move("operator", Confirmed, 0, false)
	if err := c.DiscardFinding(ctx, "operator", n, false); err != nil || get().Discarded {
		t.Error(err)
	}

	// Deleted evidence proves nothing.
	move("operator", Confirmed, 0, true)
	if err := c.DeleteEvidence(ctx, one, "operator", "the client asked"); err != nil || get().State != NeedsReview {
		t.Error(err, get().State)
	}
	move("operator", Confirmed, 0, false)
	if last := get().Changes; !strings.Contains(last[len(last)-1].What, "E-001 was deleted") {
		t.Errorf("%+v", last)
	}
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
	if count(t, c, "SELECT count(*) FROM log WHERE details LIKE '%title%' OR details LIKE '%Admin%'") != 0 {
		t.Error("the log holds the words of a finding")
	}
}

func TestFindingDraft(t *testing.T) {
	c := newCase(t)
	for _, want := range []string{"", `{"title":"a"}`, `{"title":"b"}`, ""} {
		if err := c.SaveFindingDraft(ctx, want); err != nil {
			t.Fatal(err)
		}
		if got, err := c.FindingDraft(ctx); err != nil || got != want {
			t.Errorf("%q, want %q, %v", got, want, err)
		}
	}
	if count(t, c, "SELECT count(*) FROM log WHERE details LIKE '%title%'") != 0 {
		t.Error("the log holds a draft")
	}
}

func TestViews(t *testing.T) {
	c := newCase(t)
	scoped(t, c, "10.0.0.0/24")
	scoped(t, c, "10.0.0.0/24", "app.acme.test")
	one := saved(t, c, "one")
	early := time.Now().Add(-time.Hour)
	port := func(s PortState) []ServiceSeen {
		return []ServiceSeen{{Host: "10.0.0.5", Port: 80, Protocol: "tcp", State: s}}
	}
	if err := c.Record(ctx, one, Facts{
		SeenAt: early, Services: port(PortOpen), Pages: []PageSeen{{Site: "http://10.0.0.5", URL: "http://10.0.0.5/a", Status: 200, Technologies: []string{"nginx"}}},
		Leads: []LeadSeen{{Title: "Old nginx", Severity: "low"}}, Addresses: []AddressSeen{{"app.acme.test", "10.0.4.23"}},
	}); err != nil {
		t.Fatal(err)
	}
	two := saved(t, c, "two")
	if err := c.Record(ctx, two, Facts{Services: port(PortClosed)}); err != nil {
		t.Fatal(err)
	}
	ports, err := c.Ports(ctx)
	if err != nil || len(ports) != 1 || ports[0].State != PortClosed || ports[0].Evidence != "E-002" || ports[0].FirstEvidence != "E-001" || !ports[0].FirstSeen.Before(ports[0].SeenAt) {
		t.Errorf("%+v, %v", ports, err)
	}
	if list, err := c.EvidenceList(ctx); err != nil || len(list) != 2 || list[0].Number != two {
		t.Errorf("%+v, %v", list, err)
	}
	if pages, err := c.Pages(ctx); err != nil || len(pages) != 1 || pages[0].Technologies[0] != "nginx" || pages[0].Evidence != "E-001" {
		t.Errorf("%+v, %v", pages, err)
	}
	if leads, err := c.Leads(ctx); err != nil || len(leads) != 1 || leads[0].Title != "Old nginx" {
		t.Errorf("%+v, %v", leads, err)
	}
	if assets, err := c.Assets(ctx); err != nil || len(assets) != 4 {
		t.Errorf("%+v, %v", assets, err)
	}
	if all, err := c.Scopes(ctx); err != nil || len(all) != 2 || all[0].Number != 2 || len(all[0].Entries) != 2 || len(all[1].Entries) != 1 {
		t.Errorf("%+v, %v", all, err)
	}
	waiting, err := c.Pending(ctx)
	if err != nil || len(waiting) != 1 || waiting[0].Address != "10.0.4.23" || waiting[0].Name != "app.acme.test" {
		t.Fatalf("%+v, %v", waiting, err)
	}
	if err := c.Settle(ctx, "agent", waiting[0].ID, true); err == nil {
		t.Error("the agent decided about an address")
	}
	if err := c.Settle(ctx, "operator", waiting[0].ID, true); err != nil {
		t.Error(err)
	}
	if err := c.Settle(ctx, "operator", waiting[0].ID, false); err == nil {
		t.Error("decided twice")
	}
	if waiting, _ = c.Pending(ctx); len(waiting) != 0 {
		t.Error(waiting)
	}
}
