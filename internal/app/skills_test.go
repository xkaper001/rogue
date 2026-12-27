package app_test

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func TestAddingBurpBringsItsSkills(t *testing.T) {
	w := apptest.New(t)
	w.Skills(t, apptest.Guide{Name: "burp-web", Title: "Burp", About: "Read the history first.", Risk: "active", Server: "burp"})
	check := func(want bool) {
		t.Helper()
		if err := w.App.ServerSkills(ctx); err != nil {
			t.Fatal(err)
		}
		list, _, err := w.App.Skills()
		if have := len(list) == 1 && list[0].Have && list[0].On; err != nil || have != want {
			t.Errorf("%+v, %v", list, err)
		}
	}
	helper(t, w) // about this one there are no skills
	check(false)
	w.Server.Has("send_http1_request")
	d := app.NewServerDraft()
	if err := w.App.SetServerKind(&d.Server, app.Burp); err != nil {
		t.Fatal(err)
	}
	if _, err := w.App.CheckServer(ctx, &d.Server); err != nil {
		t.Fatal(err)
	}
	if err := w.App.AddServer(d.Server); err != nil {
		t.Fatal(err)
	}
	check(true)
}
