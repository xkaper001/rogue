package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func TestTheFolderForWorkspaces(t *testing.T) {
	w := apptest.New(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ROGUE_WORKSPACES", "")
	create := func(name string) (string, error) {
		return w.App.Create(ctx, app.Draft{ID: app.NewDraft().ID, Name: name, Permission: "own_lab", Targets: rules("10.0.0.5")})
	}
	old, err := create("old")
	if err != nil || old != filepath.Join(home, "Rogue", "Workspaces", "old") {
		t.Fatal(old, err)
	}
	for _, bad := range []string{"work", "./work", filepath.Join(old, "more"), old} {
		if err := w.App.SetWorkspacesFolder(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	if err := w.App.SetWorkspacesFolder("~/Work"); err != nil {
		t.Fatal(err)
	}
	fresh, err := create("new")
	if err != nil || fresh != filepath.Join(home, "Work", "new") {
		t.Fatal(fresh, err)
	}
	if _, err := os.Stat(old); err != nil {
		t.Error("the old workspace moved")
	}
	for name, want := range map[string]string{"old": old, "new": fresh} {
		if got, err := app.Folder(name); err != nil || got != want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if _, err := create("old"); err == nil {
		t.Error("two workspaces have one name")
	}
	if list, err := w.App.List(); err != nil || len(list) != 2 {
		t.Errorf("%+v, %v", list, err)
	}
	if last, err := w.App.LastWorkspace(); err != nil || last != fresh {
		t.Errorf("%q, %v", last, err)
	}
	if err := w.App.Archive(fresh, true); err != nil {
		t.Fatal(err)
	}
	if last, err := w.App.LastWorkspace(); err != nil || last != old {
		t.Errorf("an archived one opens: %q, %v", last, err)
	}
	left, err := filepath.Glob(filepath.Join(home, "Work", ".*"))
	if err != nil || len(left) > 0 {
		t.Errorf("it left %v behind", left)
	}
	if dir, fixed, err := w.App.WorkspacesFolder(); err != nil || fixed || dir != filepath.Join(home, "Work") {
		t.Errorf("%q %v %v", dir, fixed, err)
	}
	t.Setenv("ROGUE_WORKSPACES", filepath.Join(home, "Other"))
	if dir, fixed, err := w.App.WorkspacesFolder(); err != nil || !fixed || dir != filepath.Join(home, "Other") {
		t.Errorf("the environment does not win: %q %v %v", dir, fixed, err)
	}
}

func TestTheEditorFromTheSettingsComesFirst(t *testing.T) {
	w := apptest.New(t)
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "sh -c")
	if c, from := w.App.EditorCommand(); c != "sh -c" || from != "EDITOR" {
		t.Error(c, from)
	}
	if err := w.App.SetEditor("no-such-editor-here --wait"); err == nil || !strings.Contains(err.Error(), "no program") {
		t.Error(err)
	}
	if err := w.App.SetEditor(" ls   -l "); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "cat")
	if c, from := w.App.EditorCommand(); c != "ls -l" || from != "settings" {
		t.Error(c, from)
	}
	if err := w.App.SetEditor(""); err != nil {
		t.Fatal(err)
	}
	if c, from := w.App.EditorCommand(); c != "cat" || from != "VISUAL" {
		t.Error(c, from)
	}
}

func TestTheUsualLimitsOnlyFillInTheBrief(t *testing.T) {
	w, ws := guarded(t)
	a := w.App
	check := func(want time.Duration, dollars float64, here bool) {
		t.Helper()
		u, err := ws.BriefUsual(ctx)
		d, err2 := ws.BriefDraft(ctx)
		if err != nil || err2 != nil || u.Time != want || u.Dollars != dollars || u.Here != here || d.Time != want || d.Dollars != dollars {
			t.Errorf("%+v, %v h, $%v, %v %v", u, d.Time.Hours(), d.Dollars, err, err2)
		}
	}
	check(4*time.Hour, 5, false)
	if err := a.SetBriefUsual(app.BriefUsual{Time: 8 * time.Hour, Dollars: 7.5}); err != nil {
		t.Fatal(err)
	}
	check(8*time.Hour, 7.5, false)
	if err := ws.SetBriefUsual(ctx, &app.BriefUsual{Time: 90 * time.Minute, Dollars: 2}); err != nil {
		t.Fatal(err)
	}
	check(90*time.Minute, 2, true)
	if u, err := a.BriefUsual(); err != nil || u.Time != 8*time.Hour {
		t.Errorf("the choice for one workspace counts everywhere: %+v, %v", u, err)
	}
	if err := ws.SetBriefUsual(ctx, &app.BriefUsual{}); err == nil {
		t.Error("no limit at all was taken")
	}
	if g, err := ws.Load(ctx); err != nil || g.Work != nil {
		t.Errorf("a setting approved something: %+v, %v", g.Work, err)
	}
	if err := ws.SetBriefUsual(ctx, nil); err != nil {
		t.Fatal(err)
	}
	check(8*time.Hour, 7.5, false)
}

func TestTheWidthsOfThePanesAreASettingOfThePerson(t *testing.T) {
	w := apptest.New(t)
	if err := w.App.SetPreferences(func(p *app.Preferences) { p.Left, p.Right = 44, 61 }); err != nil {
		t.Fatal(err)
	}
	if err := w.App.SetEditor(""); err != nil { // another setting keeps them
		t.Fatal(err)
	}
	if p, err := w.App.Preferences(); err != nil || p.Left != 44 || p.Right != 61 || p.List != 0 {
		t.Errorf("%+v, %v", p, err)
	}
	b, err := os.ReadFile(filepath.Join(os.Getenv("ROGUE_HOME"), "settings.json"))
	if err != nil || !strings.Contains(string(b), `"left_width"`) || strings.Contains(string(b), "list_width") {
		t.Errorf("%s, %v", b, err)
	}
}
