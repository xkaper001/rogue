package app_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	"github.com/xkaper001/rogue/internal/askpass"
)

// typed is a password nobody uses, in parts because every commit is searched for
// real ones.
func typed() string { return "Mellon" + " or" + " friend 9" }

// asked runs f, and answers its questions in turn. After the last answer it
// cancels.
func asked(t *testing.T, f func(context.Context) error, answers ...string) (questions []askpass.Question, err error) {
	t.Helper()
	a := app.NewAsking()
	done := make(chan error, 1)
	go func() { done <- f(a.In(t.Context())); a.Close() }()
	for q := a.Next(); q != nil; q = a.Next() {
		questions = append(questions, q.Question)
		if len(answers) == 0 {
			q.Cancel()
			continue
		}
		b := []byte(answers[0])
		answers = answers[1:]
		q.Answer(b)
	}
	return questions, <-done
}

// reopened is a workspace whose runner has not started, on a computer where sudo
// wants a password.
func reopened(t *testing.T) (*apptest.World, *app.Workspace) {
	t.Helper()
	w := apptest.New(t)
	w.Sudo.Password = typed()
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24")})
	t.Cleanup(func() { _ = ws.Close() })
	return w, ws
}

func TestStartingWithAPassword(t *testing.T) {
	_, ws := reopened(t)
	if err := ws.Prepare(t.Context()); err == nil || ws.Ready() {
		t.Error("it started without a password")
	}
	if qs, err := asked(t, ws.Prepare); !app.Cancelled(err) || len(qs) != 1 || ws.Ready() {
		t.Errorf("%v, %+v", err, qs)
	}
	if qs, err := asked(t, ws.Prepare, "a", "b", "c", "d"); err == nil || len(qs) != 3 || ws.Ready() {
		t.Errorf("%v, %+v", err, qs)
	}
	qs, err := asked(t, ws.Prepare, "nope", typed())
	if err != nil || len(qs) != 2 || qs[0].Again || !qs[1].Again || qs[0].Host != "" || qs[0].Program != "sudo" || !ws.Ready() {
		t.Errorf("%v, %+v", err, qs)
	}
	if qs, err := asked(t, ws.Prepare); err != nil || len(qs) != 0 {
		t.Errorf("it asked again: %v, %+v", err, qs)
	}
}

// Whatever does not come from the operator starts nothing and asks nothing.
func TestNothingInTheBackgroundAsks(t *testing.T) {
	w, ws := reopened(t)
	must(t, ws.AllowWithoutGateway(t.Context()))
	c, err := ws.Check(t.Context(), "service_scan", map[string]string{"target": "10.0.0.5"}, "10.0.0.5")
	must(t, err)
	must(t, ws.Start(t.Context(), c, "", true))
	idle(t, ws)
	if len(w.Started()) != 0 || len(w.Sudo.Asked()) != 0 || w.Sudo.Typed() != 0 {
		t.Errorf("%q ran, asked %v", w.Started(), w.Sudo.Asked())
	}
	// Not even when it starts while a question may be asked: a tool runs with the
	// context of the workspace.
	qs, err := asked(t, func(ctx context.Context) error {
		if err := ws.Start(ctx, c, "", true); err != nil {
			return err
		}
		idle(t, ws)
		return nil
	}, typed())
	if err != nil || len(qs) != 0 || len(w.Started()) != 0 {
		t.Errorf("%v, %+v, %q", err, qs, w.Started())
	}
}

func TestAWayToAskEndsWithItsWork(t *testing.T) {
	_, ws := reopened(t)
	var kept context.Context
	if _, err := asked(t, func(ctx context.Context) error { kept = ctx; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := ws.Prepare(kept); err == nil || app.Cancelled(err) || ws.Ready() {
		t.Errorf("%v", err)
	}
}

func TestClosingWhileAQuestionIsOpen(t *testing.T) {
	_, ws := reopened(t)
	a := app.NewAsking()
	done := make(chan error, 1)
	go func() { done <- ws.Prepare(a.In(context.Background())) }()
	q := a.Next()
	if ws.Ready() { // the screens ask this, and must not wait
		t.Error("it is ready before anybody answered")
	}
	must(t, ws.Close())
	select {
	case <-q.Gone():
	case <-time.After(5 * time.Second):
		t.Fatal("the question stays open")
	}
	b := []byte(typed())
	q.Answer(b) // too late
	if err := <-done; err == nil {
		t.Error("it started")
	}
}

func TestToolsHostWithPasswords(t *testing.T) {
	w := apptest.New(t)
	h := w.Host()
	h.Ready()
	set, err := w.App.SetUpHost("kali", "")
	must(t, err)
	must(t, set.ReadKey(t.Context()))
	must(t, set.Confirm())
	h.Login.Password, h.Sudo.Password = typed(), typed()+"s"
	h.Login.Prompt = "me@kali's password: "
	if err := set.SignIn(t.Context()); err == nil {
		t.Error("it signed in without a password")
	}
	if qs, err := asked(t, set.SignIn, typed()); err != nil || len(qs) != 1 || qs[0].Said != h.Login.Prompt || qs[0].Host != "kali" {
		t.Errorf("%v, %+v", err, qs)
	}
	must(t, errors.Join(set.Save(), w.App.DefaultHost("kali"), set.Close()))
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24")})
	defer ws.Close()
	qs, err := asked(t, ws.Prepare, typed(), typed()+"s")
	if err != nil || len(qs) != 2 || qs[0].Program != "ssh" || qs[1].Program != "sudo" || !ws.Ready() {
		t.Fatalf("%v, %+v", err, qs)
	}

	// The connection is lost. Rogue looks for it alone, and never asks.
	h.Lose()
	time.Sleep(50 * time.Millisecond)
	if n := len(h.Login.Asked()); n != 2 || ws.Ready() {
		t.Errorf("asked %d times", n)
	}
	go func() { time.Sleep(50 * time.Millisecond); h.Return() }()
	if qs, err := asked(t, ws.Prepare, typed()); err != nil || len(qs) != 1 || qs[0].Program != "ssh" {
		t.Errorf("%v, %+v", err, qs)
	}
}

func TestOnlyTheTerminalWillDo(t *testing.T) {
	w, ws := reopened(t)
	w.Sudo.Terminal = "sudo wants a terminal"
	qs, err := asked(t, ws.Prepare, typed())
	if app.NeedsTerminal(err) != "sudo wants a terminal" || len(qs) != 0 || w.Sudo.Typed() != 0 {
		t.Errorf("%v, %+v", err, qs)
	}
	if err := ws.Prepare(app.InTerminal(t.Context())); err != nil || w.Sudo.Typed() != 1 {
		t.Errorf("%v", err)
	}
}

func TestAPasswordThatWouldNotArrive(t *testing.T) {
	if app.CheckPassword([]byte(typed())) != nil || app.CheckPassword([]byte("a\nb")) == nil || app.CheckPassword([]byte(strings.Repeat("a", 2000))) == nil {
		t.Error("the wrong ones are refused")
	}
}
