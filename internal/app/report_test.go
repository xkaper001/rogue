package app_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	"github.com/xkaper001/rogue/internal/export"
)

func reportOf(t *testing.T, ws *app.Workspace) *app.Report {
	t.Helper()
	r, err := ws.Report(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// written is every word of a report.
func written(d export.Doc) string {
	var b strings.Builder
	for _, x := range d {
		b.WriteString(x.Text + "\n" + strings.Join(x.Head, " | ") + "\n")
		for _, r := range x.Rows {
			b.WriteString(strings.Join(r, " | ") + "\n")
		}
	}
	return b.String()
}

func check(r *app.Report, what string) (app.ReportCheck, bool) {
	i := slices.IndexFunc(r.Checks, func(c app.ReportCheck) bool { return strings.Contains(c.What, what) })
	if i < 0 {
		return app.ReportCheck{}, false
	}
	return r.Checks[i], true
}

func TestReportHoldsOnlyWhatIsConfirmed(t *testing.T) {
	ws := connected(t)
	r := reportOf(t, ws)
	text := written(r.Doc(app.ReportText{Summary: "Hello.\n\n- one\n- two"}, nil))
	if strings.Contains(text, "Tomcat out of date") || !strings.Contains(text, "nobody has confirmed it yet: F-001") {
		t.Errorf("%s", text)
	}
	if c, ok := check(r, "1 item is left out"); !ok || c.OK || !strings.Contains(c.More, "F-001 still needs review") {
		t.Errorf("%+v", r.Checks)
	}
	if err := ws.MoveFinding(ctx, 1, 1, 0); err != nil {
		t.Fatal(err)
	}
	r = reportOf(t, ws)
	text = written(r.Doc(r.Text, nil))
	head, err := ws.Case().VerifyLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"F-001 | Tomcat out of date | medium | open", "Security test: acme", "10.0.0.0/24 | 256 addresses", "10.0.0.10 | must not be touched", "Permission | ", "Tested | ", "E-002 | Service scan", head} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if _, ok := check(r, "left out"); ok {
		t.Errorf("%+v", r.Checks)
	}
	if c, _ := check(r, "Every finding has evidence"); !c.OK {
		t.Errorf("%+v", r.Checks)
	}
	if c, ok := check(r, "3 sections are empty"); !ok || !strings.Contains(c.More, "Summary, Scope and method and What went well") {
		t.Errorf("%+v", r.Checks)
	}
	if err := ws.Case().DeleteEvidence(ctx, 2, "operator", "asked to"); err != nil {
		t.Fatal(err)
	}
	r = reportOf(t, ws)
	if c, ok := check(r, "1 item is left out"); !ok || !strings.Contains(c.More, "F-001") || len(r.Findings) != 0 {
		t.Errorf("the evidence is gone, but the finding stayed: %+v", r.Checks)
	}
}

func TestReportSaysWhatChangedSince(t *testing.T) {
	ws := connected(t)
	if err := ws.MoveFinding(ctx, 1, 1, 0); err != nil {
		t.Fatal(err)
	}
	if n, err := ws.SaveReport(ctx, app.ReportText{Summary: "One"}); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if err := ws.KeepReport(ctx, app.ReportText{Summary: "Two"}); err != nil {
		t.Fatal(err)
	}
	r := reportOf(t, ws)
	if !r.Unsaved || r.Text.Summary != "Two" || r.Last().Text.Summary != "One" || r.Last().Since() != "" {
		t.Errorf("%+v", r)
	}
	if err := ws.ChangeFinding(ctx, app.FindingDraft{Number: 1, Title: "Changed", Summary: "Old", Severity: "low", Evidence: []int64{2}}); err != nil {
		t.Fatal(err)
	}
	if c, ok := check(reportOf(t, ws), "changed since version 1"); !ok || c.More != "F-001 changed" {
		t.Errorf("%+v", c)
	}
	if err := ws.DiscardFinding(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	if c, _ := check(reportOf(t, ws), "changed since version 1"); c.More != "F-001 no longer in it" {
		t.Errorf("%+v", c)
	}
	// What the agent saved is never taken for the words of a person.
	if _, err := ws.Case().SaveReport(ctx, "agent", app.ReportText{Summary: "Mine"}); err != nil {
		t.Fatal(err)
	}
	if r = reportOf(t, ws); r.Text.Summary != "Two" || r.Last().Number != 1 || r.Versions[0].By != "the agent" {
		t.Errorf("%+v", r)
	}
	c, err := ws.Checklist(ctx, "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range slices.Concat(c.Lists...) {
		for _, i := range g.Items {
			if i.ID == "report" && (!i.Done || i.Proof != "version 1 of the report") {
				t.Errorf("%+v", i)
			}
		}
	}
}

func TestReportTellsThatTheLogWasChanged(t *testing.T) {
	ws := connected(t)
	r := reportOf(t, ws)
	app.BreakLog(r, "the log was changed at entry 3")
	text := written(r.Doc(r.Text, nil))
	if strings.Count(text, "changed at entry 3") != 2 || !strings.Contains(text, "It can no longer prove who did what") {
		t.Errorf("%s", text)
	}
	if !r.Checks[0].Serious {
		t.Errorf("%+v", r.Checks)
	}
}

func TestPathInTheReport(t *testing.T) {
	ws := connected(t)
	route, ok := graphOf(t, ws).Route("domain app.acme.test", "finding F-001")
	if !ok {
		t.Fatal("no path")
	}
	if err := ws.AddPath(ctx, route); err != nil {
		t.Fatal(err)
	}
	if err := ws.AddPath(ctx, route); err == nil {
		t.Error("added twice")
	}
	r := reportOf(t, ws)
	if len(r.Text.Paths) != 1 || !r.Unsaved || strings.Contains(written(r.Doc(r.Text, nil)), "How it is connected") {
		t.Errorf("a path with an unconfirmed finding is in the report: %+v", r.Text)
	}
	if _, ok := check(r, "1 path is left out"); !ok {
		t.Errorf("%+v", r.Checks)
	}
	if err := ws.MoveFinding(ctx, 1, 1, 0); err != nil {
		t.Fatal(err)
	}
	r = reportOf(t, ws)
	if text := written(r.Doc(r.Text, nil)); !strings.Contains(text, "How it is connected") || !strings.Contains(text, "app.acme.test leads to 10.0.0.5 (DNS lookup, E-001).") || !strings.Contains(text, "E-001 | DNS lookup") {
		t.Errorf("%s", text)
	}
	if _, _, err := ws.AddToScope(ctx, "!10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	if r = reportOf(t, ws); strings.Contains(written(r.Doc(r.Text, nil)), "How it is connected") {
		t.Error("a path through something excluded is in the report")
	}
	route.Steps[0].Evidence = ""
	if err := ws.AddPath(ctx, route); err == nil {
		t.Error("added a path without evidence")
	}
}

func TestEditor(t *testing.T) {
	_, ws := lab(t)
	bin := t.TempDir()
	script := func(body string) {
		t.Helper()
		file := filepath.Join(bin, "editor")
		if err := os.WriteFile(file, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("VISUAL", file+" --wait")
	}
	seen := filepath.Join(bin, "seen")
	run := func(text string) (string, bool, error) {
		t.Helper()
		e, err := ws.Editor(text)
		if err != nil {
			t.Fatal(err)
		}
		err = e.Run()
		for _, dir := range []string{ws.Folder(), filepath.Join(ws.Folder(), ".rogue")} {
			list, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range list {
				if strings.HasPrefix(x.Name(), "editing-") {
					t.Errorf("%s stayed", x.Name())
				}
			}
		}
		got, cleaned := e.Text()
		return got, cleaned, err
	}
	script(`[ "$1" = --wait ] || exit 1; ls -l "$2" > ` + seen + `; echo more >> "$2"; echo x > "$2.swp"`)
	if got, cleaned, err := run("first\n"); err != nil || cleaned || got != "first\nmore" {
		t.Errorf("%q, %v, %v", got, cleaned, err)
	}
	// On a Mac, ls may add a sign such as @ after the permissions.
	if b, _ := os.ReadFile(seen); !strings.HasPrefix(string(b), "-rw-------") {
		t.Errorf("others can read it: %s", b)
	}
	script(`printf 'a\033[31mb\r\nc\342\200\256d' > "$2"`)
	if got, cleaned, err := run(""); err != nil || !cleaned || got != "ab\ncd" {
		t.Errorf("%q, %v, %v", got, cleaned, err)
	}
	for name, body := range map[string]string{
		"not text": `printf 'a\377' > "$2"`,
		"too long": `head -c 70000 /dev/zero | tr '\0' a > "$2"`,
		"a link":   `rm "$2"; ln -s /etc/hostname "$2"`,
		"gone":     `rm "$2"`,
		"failed":   `echo changed > "$2"; exit 3`,
	} {
		script(body)
		if got, _, err := run("before"); err == nil || got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "")
	if _, err := ws.Editor(""); err == nil {
		t.Error("opened no editor")
	}
}

func TestOpeningRemovesOnlyWhatRogueLeft(t *testing.T) {
	w := apptest.New(t)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.5")})
	dir := ws.Folder()
	mine, left := filepath.Join(dir, "editing-notes"), filepath.Join(dir, ".rogue", "editing-123")
	for _, d := range []string{mine, left} {
		if err := errors.Join(os.Mkdir(d, 0o700), os.WriteFile(filepath.Join(d, "report.txt"), []byte("text"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	if err := ws.Close(); err != nil {
		t.Fatal(err)
	}
	ws, err := w.App.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if _, err := os.Stat(filepath.Join(mine, "report.txt")); err != nil {
		t.Errorf("a folder of the operator is gone: %v", err)
	}
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what an editor left is still there: %v", err)
	}
}
