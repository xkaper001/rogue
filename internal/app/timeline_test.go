package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	"github.com/xkaper001/rogue/internal/casefile"
)

func timeline(t *testing.T, ws *app.Workspace) *app.Timeline {
	t.Helper()
	tl, err := ws.Timeline(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return tl
}

// story is every line as "kind | text | who | ref".
func story(tl *app.Timeline) string {
	var b strings.Builder
	for _, e := range tl.Events {
		b.WriteString(e.Kind + " | " + e.Text + " | " + e.By + " | " + e.Ref + "\n")
	}
	return b.String()
}

func scanXML(host, seconds string, ports ...string) string {
	return strings.Replace(apptest.NmapXML(host, ports...), "<host>", `<host endtime="`+seconds+`">`, 1)
}

func importXML(t *testing.T, ws *app.Workspace, xml string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "scan.xml")
	if err := os.WriteFile(file, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Import(ctx, file); err != nil {
		t.Fatal(err)
	}
}

func TestTimeline(t *testing.T) {
	w, ws := lab(t)
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Tomcat"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	if _, err := ws.SaveNote(ctx, "The client says\ntesting may go on"); err != nil {
		t.Fatal(err)
	}
	if err := ws.SetMode(ctx, app.Assist); err != nil {
		t.Fatal(err)
	}
	tl := timeline(t, ws)
	got := story(tl)
	for _, want := range []string{
		"mode | Changed to Assist | you | \n",
		"note | The client says testing may go on | you | E-003\n",
		"scan | Service scan of 10.0.0.5, 1 new service, 1 not seen this time | you | E-002\n",
		"scan | Service scan of 10.0.0.5 | you | E-001\n",
		"scope | Workspace created, allowed ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if n := strings.Count(got, "E-002"); n != 1 {
		t.Errorf("an action and its evidence are %d lines", n)
	}
	for _, noise := range []string{"Facts", "Tool used", "queued", "running"} {
		if strings.Contains(got, noise) {
			t.Errorf("%q is in\n%s", noise, got)
		}
	}
	if !tl.Events[2].Changed || tl.Events[3].Changed {
		t.Errorf("%+v", tl.Events[2:4])
	}

	// The words of a note go with its evidence.
	if err := ws.Case().DeleteEvidence(ctx, 3, "operator", "private"); err != nil {
		t.Fatal(err)
	}
	if got := story(timeline(t, ws)); strings.Contains(got, "testing may go on") || !strings.Contains(got, "Deleted the content of E-003: private") {
		t.Error(got)
	}
}

func TestTheTimelineTellsWhereTheProxyWent(t *testing.T) {
	_, ws := lab(t)
	if err := ws.Case().AddTraffic(ctx, []string{"a.test:80", "b.test:80", "c.test:80", "d.test:80", "e.test:80"},
		[]casefile.Blocked{{Address: "10.0.0.10", Protocol: "tcp", First: 22, Last: 22}}); err != nil {
		t.Fatal(err)
	}
	want := "The traffic proxy reached a.test:80, b.test:80, c.test:80 and 2 more. The traffic proxy was not let through to 10.0.0.10 port 22/tcp"
	if got := story(timeline(t, ws)); !strings.Contains(got, want) {
		t.Error(got)
	}
}

func TestCompareScans(t *testing.T) {
	_, ws := lab(t)
	importXML(t, ws, scanXML("10.0.0.5", "3000", "22 ssh OpenSSH", "80 http nginx"))
	importXML(t, ws, scanXML("10.0.0.5", "1000", "80 http Apache", "3306 mysql MySQL")) // older, imported later
	importXML(t, ws, scanXML("10.0.0.6", "2000", "80 http nginx"))
	tl := timeline(t, ws)
	c := tl.Compare(1, 0)
	if len(c) != 1 || c[0].Before.ID != "E-002" || !c[0].Changed() {
		t.Fatalf("%+v", c)
	}
	var got []string
	for _, p := range c[0].Ports {
		got = append(got, p.What+" "+p.Port+" "+p.Is+" ("+p.Was+")")
	}
	want := "new 22/tcp OpenSSH ()\ndifferent 80/tcp nginx (Apache)\nnot_seen 3306/tcp MySQL ()"
	if strings.Join(got, "\n") != want {
		t.Errorf("%s", strings.Join(got, "\n"))
	}
	if e := tl.Earlier(3); len(e) != 0 {
		t.Errorf("another host was offered: %+v", e)
	}
	if c := tl.Compare(2, 0); len(c) != 0 {
		t.Errorf("the first scan was compared: %+v", c)
	}
}
