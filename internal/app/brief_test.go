package app_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// guarded is a workspace behind a gateway, with an AI.
func guarded(t *testing.T) (*apptest.World, *app.Workspace) {
	t.Helper()
	w := apptest.New(t)
	w.Guard("10.0.0.10", "tcp", 1, 1000)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24"), Excludes: rules("10.0.0.10")})
	t.Cleanup(func() { _ = ws.Close() })
	must(t, ws.Prepare(t.Context()))
	addAI(t, w)
	return w, ws
}

// started approves a brief and the plan the agent writes for it.
func started(t *testing.T, w *apptest.World, ws *app.Workspace) {
	t.Helper()
	d, err := ws.BriefDraft(t.Context())
	must(t, err)
	d.Goal = "look at 10.0.0.5"
	w.AI.Does("propose_plan", `{"steps":[{"what":"Scan the host"}]}`)
	must(t, ws.StartBrief(t.Context(), d, load(t, ws).Scope.Version))
	until(t, ws, still)
}

func TestAnUnattendedJobAndItsResults(t *testing.T) {
	w, ws := guarded(t)
	started(t, w, ws)
	s := load(t, ws)
	if s.Mode != app.Autonomous || s.Work.Limits.Time != 4*time.Hour || s.Work.Limits.Dollars+float64(s.Work.Limits.Tokens) == 0 || s.Away != nil || len(w.Started()) != 0 {
		t.Fatalf("%+v %q", s.Work, w.Started())
	}
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
	w.AI.Does("start_step", `{"number":1}`).Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`).
		Does("shell", `{"command":"hydra -l root -P words.txt ssh://10.0.0.5","why":"to try"}`).
		Does("finish_step", `{"number":1,"state":"done","result":"ssh is open"}`).Does("finish_goal", `{"summary":"One port is open."}`)
	must(t, ws.ApprovePlan(t.Context(), *s.Work))
	until(t, ws, still)
	s = load(t, ws)
	if s.Work.State != "done" || len(s.Away.Services) != 1 || len(s.Away.Skipped) != 1 || len(s.Away.Blocked) != 1 {
		t.Fatalf("%+v %+v", s.Work, s.Away)
	}
	if j := s.Away.Skipped[0]; !strings.Contains(j.Command, "hydra") || j.About != "10.0.0.5" || j.Reason == "" {
		t.Errorf("%+v", j)
	}
	if slices.ContainsFunc(w.Started(), func(c string) bool { return strings.Contains(c, "hydra") }) {
		t.Error("it guessed passwords without the brief")
	}
	for _, want := range []bool{true, false} {
		if got, err := ws.Unseen(t.Context(), s); err != nil || got != want {
			t.Error(got, err)
		}
		must(t, ws.Seen(t.Context(), s))
	}
}

func TestABriefIsForOneScope(t *testing.T) {
	w, ws := guarded(t)
	started(t, w, ws)
	s := load(t, ws)
	old := s.Scope.Version
	d := app.BriefOf(*s.Work)
	if d.Goal != "look at 10.0.0.5" || !d.Allows(app.AllowScan) || !d.Allows(app.AllowCommands) || d.Allows(app.AllowPasswords) || d.Allows(app.AllowExploits) {
		t.Fatalf("%+v", d)
	}

	// A change of the scope stops what the agent does.
	release := w.Hold()
	defer release()
	w.AI.Does("start_step", `{"number":1}`).Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`)
	must(t, ws.ApprovePlan(t.Context(), *s.Work))
	until(t, ws, func(app.AgentView) bool { return len(w.Started()) > 0 })
	_, _, err := ws.AddToScope(t.Context(), "!10.0.0.20")
	must(t, err)
	until(t, ws, still)
	s = load(t, ws)
	if s.Work.State != "paused" || !strings.Contains(s.Work.Reason, "scope changed") || ws.Busy() != 0 {
		t.Fatalf("%+v, %d work", s.Work, ws.Busy())
	}
	must(t, ws.Continue(t.Context(), false))
	until(t, ws, still)
	if n := len(w.Started()); n != 1 {
		t.Errorf("%d tools ran with the old brief", n)
	}
	if err := ws.ChangeBrief(t.Context(), d, old); !errors.Is(err, app.ErrScopeMoved) {
		t.Error(err)
	}
	must(t, ws.ChangeBrief(t.Context(), d, s.Scope.Version))
	if s = load(t, ws); s.Work.Brief.Revision != s.Scope.Version || !slices.Contains(s.Work.Brief.Excluded, "10.0.0.20") {
		t.Errorf("%+v", s.Work.Brief)
	}
}

func TestNothingWorksAloneWithoutTheGateway(t *testing.T) {
	w, ws := withAgent(t)
	addAI(t, w)
	d, err := ws.BriefDraft(t.Context())
	must(t, err)
	d.Goal = "look around"
	if ws.MayWorkAlone() == nil || ws.StartBrief(t.Context(), d, 1) == nil || ws.Mode() != app.Direct || w.AI.Requests() != 0 {
		t.Error("it may work alone here", ws.Mode())
	}
}

func TestBriefDrafts(t *testing.T) {
	_, ws := guarded(t)
	d, err := ws.BriefDraft(t.Context())
	must(t, err)
	d.Goal, d.Step = "look around", "time"
	d.Allow(app.AllowPasswords, true)
	d.MayLock = true
	must(t, ws.KeepBriefDraft(t.Context(), d))
	got, err := ws.BriefDraft(t.Context())
	must(t, err)
	if got.Step != "time" || !got.Allows(app.AllowPasswords) || !got.MayLock {
		t.Errorf("%+v", got)
	}
	// Switching it on again asks again.
	got.Allow(app.AllowPasswords, false)
	got.Allow(app.AllowPasswords, true)
	if got.MayLock {
		t.Error("an old answer counts")
	}
	if ws.StartBrief(t.Context(), got, 1) == nil {
		t.Error("password guessing without the client's yes")
	}
	for s, want := range map[string]time.Duration{"6": 6 * time.Hour, "2.5": 150 * time.Minute, "90m": 90 * time.Minute, "1h30m": 90 * time.Minute, "0": 0, "x": 0, "500": 0, "-2": 0} {
		if d, err := app.Hours(s); d != want || (err != nil) != (want == 0) {
			t.Errorf("%q: %s %v", s, d, err)
		}
	}
}

func TestStoppingEverything(t *testing.T) {
	w, ws := guarded(t)
	started(t, w, ws)
	release := w.Hold()
	defer release()
	w.AI.Does("start_step", `{"number":1}`).Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`)
	must(t, ws.ApprovePlan(t.Context(), *load(t, ws).Work))
	until(t, ws, func(app.AgentView) bool { return len(w.Started()) > 0 })
	c, err := ws.Check(t.Context(), app.OwnCommand, nil, "nmap -sV 10.0.0.6")
	must(t, err)
	must(t, ws.Start(t.Context(), c, "", true))
	must(t, ws.StopAll(t.Context()))
	if s := load(t, ws); ws.Busy() != 0 || ws.Agent().Busy || s.Work.State != "paused" {
		t.Errorf("%d work, %+v", ws.Busy(), s.Work)
	}
}
