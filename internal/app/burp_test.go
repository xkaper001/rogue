package app_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/burp/burptest"
)

func TestBurpGetsItsOldSettingsBackOnlyWithAYes(t *testing.T) {
	w, ws := guarded(t)
	b := burptest.New()
	w.Server.Burp = b
	before := b.Text("user_options") + b.Text("project_options")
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
	if b.Changes() > 0 {
		t.Error("adding Burp changed its settings")
	}
	if err := errors.Join(ws.UseServer(ctx, d.ID, true), ws.ConnectServer(ctx, d.ID)); err != nil {
		t.Fatal(err)
	}
	if got := b.Send(ctx, "10.0.0.5", 80, "hello"); !strings.HasSuffix(got, "hello") {
		t.Errorf("%q", got)
	}
	if left, err := w.App.LeftBehind(); err != nil || len(left) > 0 {
		t.Errorf("it is in use: %v, %v", left, err)
	}
	if _, err := w.App.RestoreServer(ctx, d.ID); err == nil {
		t.Error("restored while a workspace uses it")
	}
	if err := ws.Close(); err != nil { // as after a crash, nobody was asked
		t.Fatal(err)
	}
	left, err := w.App.LeftBehind()
	if err != nil || len(left) != 1 || left[0].ID != d.ID {
		t.Fatalf("%v, %v", left, err)
	}
	var wg sync.WaitGroup
	for range 20 { // several screens may look at once
		wg.Go(func() {
			if left, err := w.App.LeftBehind(); err != nil || len(left) != 1 {
				t.Errorf("another look hid it: %v, %v", left, err)
			}
		})
	}
	wg.Wait()
	if got := b.Send(ctx, "10.0.0.5", 80, "hello"); got != "<no response>" || len(b.Direct()) > 0 {
		t.Errorf("without a yes it reached something: %q %v", got, b.Direct())
	}
	if err := w.App.RemoveServer(d.ID); !errors.Is(err, app.ErrOldSettings) {
		t.Errorf("%v", err)
	}
	if note, err := w.App.RestoreServer(ctx, d.ID); err != nil || !strings.Contains(note, "no longer goes through Rogue") {
		t.Fatalf("%q, %v", note, err)
	}
	if after := b.Text("user_options") + b.Text("project_options"); after != before {
		t.Errorf("%s\n%s", before, after)
	}
	if left, err := w.App.LeftBehind(); err != nil || len(left) > 0 {
		t.Errorf("%v, %v", left, err)
	}
	if err := w.App.RemoveServer(d.ID); err != nil {
		t.Error(err)
	}
}
