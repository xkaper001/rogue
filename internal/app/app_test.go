package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

var ctx = context.Background()

func rules(values ...string) (out []app.Rule) {
	for _, v := range values {
		out = append(out, app.Rule{Value: v})
	}
	return out
}

func lab(t *testing.T) (*apptest.World, *app.Workspace) {
	w := apptest.New(t)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24", "app.acme.test"), Excludes: rules("10.0.0.10")})
	t.Cleanup(func() {
		if err := ws.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := ws.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	return w, ws
}

func load(t *testing.T, ws *app.Workspace) *app.Snapshot {
	t.Helper()
	s, err := ws.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func start(t *testing.T, ws *app.Workspace, kind, field, value string) {
	t.Helper()
	c, err := ws.Check(ctx, kind, map[string]string{field: value}, value)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Start(ctx, c, "", true); err != nil {
		t.Fatal(err)
	}
	idle(t, ws)
}

func idle(t *testing.T, ws *app.Workspace) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ws.Busy() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still working")
		}
	}
}

func TestDraftsAreKeptAndContactNobody(t *testing.T) {
	w := apptest.New(t)
	d := app.NewDraft()
	d.Step, d.Name, d.Permission, d.Reference = "targets", "acme", "client", "ACME-1"
	d.Targets = []app.Rule{{Value: "app.acme.test", Whole: true}}
	if err := w.App.SaveDraft(*d); err != nil {
		t.Fatal(err)
	}
	list, err := w.App.List()
	if err != nil || len(list) != 1 || list[0].Draft != d.ID || list[0].Name != "acme" {
		t.Fatalf("%+v, %v", list, err)
	}
	got, err := w.App.LoadDraft(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	got.Saved = time.Time{}
	if !reflect.DeepEqual(got, d) {
		t.Errorf("%+v\n%+v", got, d)
	}
	files, _ := filepath.Glob(filepath.Join(os.Getenv("ROGUE_HOME"), "drafts", "*"))
	for _, f := range append(files, filepath.Dir(files[0])) {
		if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("others can read %s: %v, %v", f, info.Mode(), err)
		}
	}
	for _, bad := range []string{"", "../x", strings.Repeat("a", 26)} {
		if _, err := w.App.LoadDraft(bad); err == nil {
			t.Errorf("loaded %q", bad)
		}
	}
	dir, err := w.App.Create(ctx, *d)
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := w.App.List(); len(list) != 1 || list[0].Draft != "" || list[0].Folder != dir {
		t.Errorf("%+v", list)
	}
	if n := w.Lookups(); len(n) != 0 {
		t.Errorf("a draft looked up %v", n)
	}
	if err := w.App.Archive(dir, true); err != nil {
		t.Fatal(err)
	}
	if list, _ := w.App.List(); len(list) != 1 || !list[0].Archived {
		t.Errorf("%+v", list)
	}
	if _, err := os.Stat(filepath.Join(dir, ".rogue")); err != nil {
		t.Error("archiving moved the workspace")
	}
}

func TestSnapshot(t *testing.T) {
	w, ws := lab(t)
	s := load(t, ws)
	names := func(s *app.Snapshot) (out []string) {
		for _, x := range s.Targets {
			out = append(out, x.Name+" "+x.State)
		}
		return out
	}
	if got := names(s); !slices.Equal(got, []string{"10.0.0.0/24 in scope", "app.acme.test in scope", "10.0.0.10 excluded"}) &&
		!slices.Equal(got, []string{"app.acme.test in scope", "10.0.0.0/24 in scope", "10.0.0.10 excluded"}) {
		t.Errorf("%q", got)
	}
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "3306 mysql MySQL"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	time.Sleep(2 * time.Millisecond)
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "8080 http Tomcat"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	w.Answer("dig", "app.acme.test. 60 IN A 10.0.4.23\n")
	w.Name("app.acme.test", "10.0.4.23")
	start(t, ws, "dns_lookup", "name", "app.acme.test")

	s = load(t, ws)
	states := map[string]string{}
	for _, p := range s.Ports {
		states[p.Name()] = p.State
	}
	if want := map[string]string{"22/tcp": "open", "3306/tcp": "last seen open", "8080/tcp": "newly open"}; !reflect.DeepEqual(states, want) {
		t.Errorf("%v", states)
	}
	if got := names(s); !slices.Contains(got, "10.0.0.5 in scope") || !slices.Contains(got, "10.0.4.23 needs review") {
		t.Errorf("%q", got)
	}
	if len(s.Jobs) != 3 || len(s.Evidence) != 3 || s.Jobs[0].Evidence[0] != "E-003" || s.Evidence[2].About != "10.0.0.5" {
		t.Errorf("%+v\n%+v", s.Jobs, s.Evidence)
	}
	if len(s.Scope.Pending) != 1 || s.Scope.Pending[0].Address != "10.0.4.23" {
		t.Fatalf("%+v", s.Scope.Pending)
	}

	doc, err := ws.Read(ctx, 2)
	if err != nil || !slices.Contains(doc.Reader, "8080/tcp   open            Tomcat") || !strings.Contains(doc.Original[0], "<nmaprun") {
		t.Errorf("%+v, %v", doc, err)
	}

	if !s.Scope.Pending[0].Machine {
		t.Error("a private address needs its own line in the scope")
	}
	w.Answer("dig", "app.acme.test. 60 IN A 203.0.113.9\n")
	w.Name("app.acme.test", "203.0.113.9")
	start(t, ws, "dns_lookup", "name", "app.acme.test")
	s = load(t, ws)
	if len(s.Scope.Pending) != 2 || s.Scope.Pending[1].Machine {
		t.Fatalf("%+v", s.Scope.Pending)
	}

	// Allowing a public address covers the website, not the machine.
	if _, err := ws.Settle(ctx, s.Scope.Pending[1], true); err != nil {
		t.Fatal(err)
	}
	s = load(t, ws)
	if len(s.Scope.Pending) != 1 || s.Scope.Version != 2 || len(s.Scope.Entries) != 3 || !slices.Contains(names(s), "203.0.113.9 needs review") {
		t.Errorf("%+v", s.Scope)
	}
	if c, err := ws.Check(ctx, "service_scan", map[string]string{"target": "203.0.113.9"}, ""); err != nil || c.Answer == app.RunNow {
		t.Errorf("the whole machine is allowed now: %+v, %v", c, err)
	}
	if c, err := ws.Check(ctx, "page_check", map[string]string{"url": "http://app.acme.test/"}, ""); err != nil || c.Answer != app.RunNow {
		t.Errorf("%+v, %v", c, err)
	}
	if _, err := ws.Settle(ctx, s.Scope.Pending[0], false); err != nil {
		t.Fatal(err)
	}
	if s = load(t, ws); len(s.Scope.Pending) != 0 || !slices.Contains(names(s), "10.0.4.23 excluded") {
		t.Errorf("%+v", s.Scope)
	}
}

func TestStartRunsOnlyWhatWasShown(t *testing.T) {
	w, ws := lab(t)
	check := func(command string) app.Check {
		t.Helper()
		c, err := ws.Check(ctx, app.OwnCommand, nil, command)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := ws.Start(ctx, check("nmap 10.0.0.10"), "10.0.0.10", true); err == nil {
		t.Error("an excluded host was started")
	}
	outside := check("nmap 10.9.9.9")
	if outside.Answer != app.TypeHost || outside.Reaches[0].InScope {
		t.Fatalf("%+v", outside)
	}
	if err := ws.Start(ctx, outside, "10.9.9.8", true); err == nil {
		t.Error("the wrong name was accepted")
	}
	unclear := check("H=10.0.0; nmap $H.5")
	if unclear.Answer != app.AskFirst || len(unclear.Reasons) == 0 {
		t.Fatalf("%+v", unclear)
	}
	if err := ws.Start(ctx, unclear, "", false); err == nil {
		t.Error("started without a yes")
	}
	many := check("hydra -L users.txt -P words.txt ssh://10.0.0.5")
	if many.Confirm == "" {
		t.Fatalf("%+v", many)
	}
	if err := ws.Start(ctx, many, "", false); err == nil {
		t.Error("started without a yes to the lock warning")
	}

	fine := check("nmap 10.0.0.5")
	if _, _, err := ws.AddToScope(ctx, "!10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	var changed *app.Changed
	if err := ws.Start(ctx, fine, "", true); !errors.As(err, &changed) || changed.Now.Answer != app.Refused {
		t.Errorf("%v", err)
	}
	if got := w.Started(); len(got) != 0 {
		t.Errorf("started %q", got)
	}
	if err := ws.Start(ctx, outside, "10.9.9.9", true); err != nil {
		t.Error(err)
	}
	idle(t, ws)
	if got := w.Started(); len(got) != 1 {
		t.Errorf("started %q", got)
	}
}

func TestUpdates(t *testing.T) {
	w, ws := lab(t)
	w.Answer("nmap", "line one\nbad \x1b[2Jline\nthree")
	release := w.Hold()
	defer release()
	c, err := ws.Check(ctx, app.OwnCommand, nil, "nmap 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Start(ctx, c, "", true); err != nil {
		t.Fatal(err)
	}
	limit, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var lines []string
	for len(lines) < 3 {
		u, ok := ws.Next(limit)
		if !ok {
			t.Fatal("no output arrived")
		}
		if l := u.Tails[1]; l != nil {
			lines = l
		}
	}
	if strings.Contains(strings.Join(lines, ""), "\x1b") || lines[0] != "line one" {
		t.Errorf("%q", lines)
	}
	if ws.Busy() != 1 {
		t.Error("nothing runs")
	}
	// A smaller scope stops it.
	if _, stopped, err := ws.AddToScope(ctx, "!10.0.0.5"); err != nil || stopped != 1 {
		t.Errorf("stopped %d, %v", stopped, err)
	}
	for {
		u, ok := ws.Next(limit)
		if !ok {
			t.Fatal("the end was not reported")
		}
		if len(u.Ended) > 0 {
			if u.Ended[0].State != "cancelled" || !strings.Contains(u.Ended[0].Reason, "scope") {
				t.Errorf("%+v", u.Ended)
			}
			break
		}
	}
	if j := load(t, ws).Jobs[0]; j.Running || j.State != "cancelled" {
		t.Errorf("%+v", j)
	}
}

func TestToolsStartOnlyWhileTheTerminalIsFree(t *testing.T) {
	w := apptest.New(t)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.5")})
	defer ws.Close()
	start(t, ws, "service_scan", "target", "10.0.0.5")
	if j := load(t, ws).Jobs[0]; j.State != "failed" || len(w.Started()) != 0 {
		t.Errorf("%+v", j)
	}
}

func TestScopeEditor(t *testing.T) {
	w, ws := lab(t)
	if _, _, err := ws.AddToScope(ctx, "10.0.0.0/24"); err == nil {
		t.Error("added twice")
	}
	if _, _, err := ws.AddToScope(ctx, "not a target!"); err == nil {
		t.Error("nonsense was added")
	}
	w.Name("app.acme.test", "203.0.113.5")
	addrs, _, err := ws.LookUp(ctx, "app.acme.test")
	if err != nil || len(addrs) != 1 {
		t.Fatal(addrs, err)
	}
	_, err1 := ws.ConfirmAddresses(ctx, "app.acme.test", addrs)
	_, err2 := ws.SetCovers(ctx, "app.acme.test", true)
	_, err3 := ws.RemoveFromScope(ctx, app.ScopeEntry{Value: "10.0.0.10", Excluded: true})
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	s := load(t, ws).Scope
	if s.Version != 4 || len(s.Entries) != 2 || len(s.History) != 4 {
		t.Errorf("%+v", s)
	}
	for i, want := range []string{"removed 10.0.0.10 (never touch)", "app.acme.test: now whole server", "app.acme.test: addresses confirmed", "added 10.0.0.0/24"} {
		if !slices.Contains(s.History[i].Changes, want) {
			t.Errorf("version %d: %q", s.History[i].Number, s.History[i].Changes)
		}
	}
}

func TestLookAtAndImport(t *testing.T) {
	_, ws := lab(t)
	file := filepath.Join(t.TempDir(), "my scan.xml")
	if err := os.WriteFile(file, []byte(apptest.NmapXML("10.7.7.7", "80 http nginx")), 0o600); err != nil {
		t.Fatal(err)
	}
	dropped := strings.ReplaceAll(file, " ", `\ `) + " "
	got, err := ws.LookAt(ctx, dropped)
	if err != nil || got.Hosts != 1 || got.New != 1 || !slices.Equal(got.Review, []string{"10.7.7.7"}) || got.Evidence != "" {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err = ws.Import(ctx, "'"+file+"'"); err != nil || got.Evidence != "E-001" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestFindingDraftIsKept(t *testing.T) {
	w, ws := lab(t)
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "8080 http Tomcat"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	d := app.FindingDraft{Step: "severity", Title: "Admin page", Severity: "medium", Host: "10.0.0.5", Port: 8080, Protocol: "tcp", Evidence: []int64{1}}
	if err := ws.KeepFindingDraft(ctx, d); err != nil {
		t.Fatal(err)
	}
	if got, err := ws.UnfinishedFinding(ctx); err != nil || !reflect.DeepEqual(*got, d) || got.Where() != "10.0.0.5:8080" {
		t.Errorf("%+v, %v", got, err)
	}
	if id, err := ws.SaveFinding(ctx, d); err != nil || id != "F-001" {
		t.Fatal(id, err)
	}
	if got, err := ws.UnfinishedFinding(ctx); err != nil || got != nil {
		t.Errorf("%+v, %v", got, err)
	}
	if err := ws.MoveFinding(ctx, 1, 1, 0); err != nil {
		t.Fatal(err)
	}
	if f := load(t, ws).Findings[0]; f.State != 1 || f.By != "you" || f.ID != "F-001" {
		t.Errorf("%+v", f)
	}
}
