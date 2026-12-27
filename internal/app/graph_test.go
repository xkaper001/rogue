package app_test

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func graphOf(t *testing.T, ws *app.Workspace) *app.Graph {
	t.Helper()
	g, err := ws.Graph(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// connected is a case where a name leads to a host with a finding.
func connected(t *testing.T) *app.Workspace {
	t.Helper()
	w, ws := lab(t)
	w.Name("app.acme.test", "10.0.0.5")
	w.Answer("dig", "app.acme.test. 300 IN A 10.0.0.5\n")
	start(t, ws, "dns_lookup", "name", "app.acme.test")
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Tomcat"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	if _, err := ws.SaveFinding(ctx, app.FindingDraft{Title: "Tomcat out of date", Summary: "Old", Severity: "medium", Host: "10.0.0.5", Port: 8080, Protocol: "tcp", Evidence: []int64{2}}); err != nil {
		t.Fatal(err)
	}
	return ws
}

func TestGraph(t *testing.T) {
	ws := connected(t)
	g := graphOf(t, ws)
	var got []string
	for _, l := range g.Links {
		got = append(got, g.Item(l.From).Title+" "+l.Words+" "+g.Item(l.To).Title+", "+l.How+" "+l.Evidence)
	}
	want := "10.0.0.5 offers 22/tcp ssh, Service scan E-002\n10.0.0.5 offers 8080/tcp http, Service scan E-002\n8080/tcp http has the finding F-001 medium, Service scan E-002\napp.acme.test leads to 10.0.0.5, DNS lookup E-001"
	if strings.Join(got, "\n") != want {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
	if x := g.Item("host 10.0.0.10"); x.State != app.Excluded || x.Column != 1 {
		t.Errorf("%+v", x)
	}
	if x := g.Item("finding F-001"); !x.ToReview || x.Sub != "Tomcat out of date" || x.Column != 3 {
		t.Errorf("%+v", x)
	}
	if err := ws.PinItem(ctx, "service 10.0.0.5 8080/tcp", true); err != nil {
		t.Fatal(err)
	}
	if x := graphOf(t, ws).Item("service 10.0.0.5 8080/tcp"); !x.Pinned {
		t.Errorf("%+v", x)
	}
	if err := ws.PinItem(ctx, "service 10.0.0.5 8080/tcp", false); err != nil {
		t.Fatal(err)
	}
	if x := graphOf(t, ws).Item("service 10.0.0.5 8080/tcp"); x.Pinned {
		t.Errorf("%+v", x)
	}
	if ws.PinItem(ctx, "nonsense", true) == nil {
		t.Error("pinned nonsense")
	}
}

func TestRoute(t *testing.T) {
	ws := connected(t)
	g := graphOf(t, ws)
	r, ok := g.Route("domain app.acme.test", "finding F-001")
	if !ok || len(r.Steps) != 3 || !r.Whole() {
		t.Fatalf("%+v", r)
	}
	if want := "The name app.acme.test leads to 10.0.0.5, which offers Tomcat on port 8080/tcp, where F-001 was found. F-001 says: Tomcat out of date."; r.Shows != want {
		t.Errorf("%s", r.Shows)
	}
	if got := strings.Join(r.Notes, " "); got != "Every step has saved evidence. F-001 still needs your review before it goes in the report." {
		t.Error(got)
	}
	// The other way round reads the other way round.
	if r, _ = g.Route("finding F-001", "domain app.acme.test"); r.Steps[2].Words != "10.0.0.5 is an address of app.acme.test" {
		t.Errorf("%+v", r.Steps)
	}
	// Without its evidence a step says so.
	if err := ws.Case().DeleteEvidence(ctx, 1, "operator", "private"); err != nil {
		t.Fatal(err)
	}
	r, ok = graphOf(t, ws).Route("domain app.acme.test", "host 10.0.0.5")
	if !ok || r.Whole() || r.Steps[0].How != "Rogue looked it up" || r.Notes[0] != "Step 1 has no saved evidence." {
		t.Errorf("%+v", r)
	}
}

// What is excluded is drawn, but nothing leads to it or through it.
func TestRouteNeverTouchesWhatIsExcluded(t *testing.T) {
	ws := connected(t)
	if _, _, err := ws.AddToScope(ctx, "!10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	g := graphOf(t, ws)
	if x := g.Item("host 10.0.0.5"); x.State != app.Excluded {
		t.Errorf("%+v", x)
	}
	for _, a := range g.Items {
		for _, b := range g.Items {
			r, ok := g.Route(a.ID, b.ID)
			for _, x := range r.Items {
				if ok && x.Target == "10.0.0.5" {
					t.Errorf("%s to %s goes over %s", a.ID, b.ID, x.ID)
				}
			}
		}
	}
}
