package app_test

import (
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func item(t *testing.T, ws *app.Workspace, target, id string) app.CheckItem {
	t.Helper()
	l, err := ws.Checklist(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range l.Lists {
		for _, g := range list {
			for _, i := range g.Items {
				if i.ID == id {
					return i
				}
			}
		}
	}
	t.Fatalf("there is no item %s", id)
	return app.CheckItem{}
}

func TestChecklistFollowsTheCase(t *testing.T) {
	w, ws := lab(t)
	const host = "10.0.0.5"
	if i := item(t, ws, host, "scan"); i.Done || i.By != "" {
		t.Errorf("%+v", i)
	}
	w.Answer("nmap", apptest.NmapXML(host, "22 ssh OpenSSH", "8080 http Tomcat"))
	start(t, ws, "service_scan", "target", host)
	for id, want := range map[string]app.CheckItem{
		"scan":        {Done: true, Proof: "E-001", By: "Rogue"},
		"versions":    {Done: true, Proof: "E-001", By: "Rogue"},
		"all_ports":   {Now: "not yet"},
		"every_port":  {Now: "0 of 2"},
		"web_servers": {Now: "0 of 1"},
		"confirmed":   {Now: "none yet"},
	} {
		if i := item(t, ws, host, id); i.Done != want.Done || i.Proof != want.Proof || i.By != want.By || i.Now != want.Now {
			t.Errorf("%s: %+v", id, i)
		}
	}
	// Another machine learns nothing from it.
	if i := item(t, ws, "10.0.0.6", "scan"); i.Done {
		t.Errorf("%+v", i)
	}
	w.Answer("nmap", apptest.NmapXML(host, "22 ssh OpenSSH", "8080 http Tomcat"))
	start(t, ws, "full_port_scan", "target", host)
	if i := item(t, ws, host, "all_ports"); !i.Done || i.Proof != "E-002" {
		t.Errorf("%+v", i)
	}
	// Rogue's tick goes with its proof, and a person's stays.
	if err := ws.TickItem(ctx, host, "scan", false, "seen by hand"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int64{1, 2} {
		if err := ws.Case().DeleteEvidence(ctx, n, "operator", "private"); err != nil {
			t.Fatal(err)
		}
	}
	if i := item(t, ws, host, "all_ports"); i.Done {
		t.Errorf("%+v", i)
	}
	if i := item(t, ws, host, "scan"); !i.Done || i.By != "you" || i.Reason != "seen by hand" || i.Proof != "" {
		t.Errorf("%+v", i)
	}
	if err := ws.UntickItem(ctx, host, "scan"); err != nil {
		t.Fatal(err)
	}
	if i := item(t, ws, host, "scan"); i.Done {
		t.Errorf("%+v", i)
	}
	if err := ws.TickItem(ctx, host, "nothing", false, "x"); err == nil {
		t.Error("ticked an item that does not exist")
	}
}

// Work that failed, was cut off or was blocked proves nothing.
func TestChecklistIgnoresWorkThatDidNotWork(t *testing.T) {
	w, ws := lab(t)
	const host = "10.0.0.5"
	release := w.Hold()
	defer release()
	c, err := ws.Check(ctx, "full_port_scan", map[string]string{"target": host}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Start(ctx, c, "", true); err != nil {
		t.Fatal(err)
	}
	for len(w.Started()) == 0 {
		time.Sleep(time.Millisecond)
	}
	for _, j := range load(t, ws).Jobs {
		if err := ws.Stop(ctx, j.ID); err != nil {
			t.Fatal(err)
		}
	}
	idle(t, ws)
	for _, id := range []string{"scan", "all_ports"} {
		if i := item(t, ws, host, id); i.Done {
			t.Errorf("%s: %+v", id, i)
		}
	}
}

func TestChecklistOfAWebApp(t *testing.T) {
	w, ws := lab(t)
	const name = "app.acme.test"
	w.Name(name, "10.0.0.7")
	w.Answer("whatweb", `[{"target":"http://app.acme.test/","http_status":200,"plugins":{"nginx":{}}}]`)
	start(t, ws, "web_fingerprint", "url", "http://app.acme.test/")
	if i := item(t, ws, name, "technologies"); !i.Done {
		t.Errorf("%+v\n%+v", i, load(t, ws).Jobs)
	}
	w.Answer("nmap", apptest.NmapXML("10.0.0.7", "80 http nginx"))
	start(t, ws, "service_scan", "target", "10.0.0.7")
	// The machine behind the name was looked at through it.
	if i := item(t, ws, "10.0.0.7", "web_servers"); !i.Done {
		t.Errorf("%+v", i)
	}
	for _, x := range load(t, ws).Checkable() {
		if x.State == app.Excluded || x.Kind == app.RangeTarget {
			t.Errorf("%+v has a checklist", x)
		}
	}
}
