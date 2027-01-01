package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

func withAgent(t *testing.T, limits ...string) (*apptest.World, *app.Workspace) {
	t.Helper()
	w := apptest.New(t)
	ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24"), Excludes: rules(limits...)})
	t.Cleanup(func() { _ = ws.Close() })
	must(t, ws.Prepare(t.Context()))
	return w, ws
}

func addAI(t *testing.T, w *apptest.World) {
	t.Helper()
	d := app.AIDraft{AI: app.AI{Address: "https://api.example.com/v1", Model: "example-large", Window: 200_000}}
	if err := w.App.SetKey(&d.AI, "made-up-key-1234"); err != nil {
		t.Fatal(err)
	}
	d.Fill()
	if err := w.App.AddAI(d.AI); err != nil {
		t.Fatal(err)
	}
}

// until waits for the agent to reach a state.
func until(t *testing.T, ws *app.Workspace, ok func(app.AgentView) bool) app.AgentView {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if v := ws.Agent(); ok(v) {
			return v
		}
	}
	t.Fatalf("it never happened: %+v", ws.Agent())
	return app.AgentView{}
}

func still(v app.AgentView) bool { return !v.Busy }
func asks(v app.AgentView) bool  { return v.Step != nil && v.Step.Waits }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestTheAgentNeedsAnAI(t *testing.T) {
	_, ws := withAgent(t)
	if err := ws.Say(t.Context(), "", "hello"); !errors.Is(err, app.ErrNoAI) {
		t.Error(err)
	}
	if ws.Mode() != app.Plan {
		t.Error(ws.Mode())
	}
}

func TestLearnOnlySuggests(t *testing.T) {
	w, ws := withAgent(t)
	addAI(t, w)
	ctx := t.Context()
	must(t, ws.SetMode(ctx, app.Learn))
	w.AI.Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`).Says("I suggested a scan. See E-999.")
	must(t, ws.Say(ctx, "10.0.0.5", "what now?"))
	until(t, ws, still)
	c, err := ws.Chat(ctx, "10.0.0.5")
	must(t, err)
	if len(c.Turns) != 3 || !slices.Equal(c.Turns[2].Missing, []string{"E-999"}) || len(c.Turns[1].Did) != 1 {
		t.Fatalf("%+v", c)
	}
	s, err := ws.Load(ctx)
	must(t, err)
	if len(s.Jobs) != 1 || s.Jobs[0].State != "proposed" || slices.ContainsFunc(w.Started(), func(c string) bool { return strings.Contains(c, "10.0.0.5") }) {
		t.Errorf("%+v, ran %q", s.Jobs, w.Started())
	}
	if err := ws.SetGoal(ctx, "", "find it"); err == nil {
		t.Error("a goal in Learn")
	}
}

func TestPlanAsksBeforeEachStep(t *testing.T) {
	w, ws := withAgent(t, "10.0.0.10")
	addAI(t, w)
	ctx := t.Context()
	must(t, ws.SetMode(ctx, app.Plan))
	w.AI.Does("propose_plan", `{"steps":[{"what":"Scan the host","why":"to see what runs"}]}`)
	must(t, ws.SetGoal(ctx, "", "look at 10.0.0.5"))
	until(t, ws, still)
	s, err := ws.Load(ctx)
	must(t, err)
	if s.Mode != app.Plan || s.Work == nil || len(s.Work.Plan) != 1 || len(w.Started()) != 0 {
		t.Fatalf("%+v", s.Work)
	}
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
	w.AI.Does("start_step", `{"number":1}`).Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`).
		Does("finish_step", `{"number":1,"state":"done","result":"ssh is open"}`).Does("finish_goal", `{"summary":"One port is open."}`)
	must(t, ws.ApprovePlan(ctx, *s.Work))
	v := until(t, ws, asks)
	if v.Step.Why != "to see" || !strings.Contains(v.Step.Check.Command, "nmap") || !v.Step.Check.Reaches[0].InScope {
		t.Fatalf("%+v", v.Step)
	}
	must(t, ws.ApproveStep(ctx, v.Step.ID, "", false))
	until(t, ws, still)
	s, err = ws.Load(ctx)
	must(t, err)
	if s.Work.State != "done" || len(s.Ports) != 1 {
		t.Errorf("%+v", s.Work)
	}
	if strings.Contains(w.AI.Sent(), "10.0.0.10") || strings.Contains(w.AI.Sent(), "made-up-key") {
		t.Error("the AI heard of something it must not")
	}
	seen, err := ws.SeenByAI(ctx, "")
	must(t, err)
	if !strings.Contains(seen, "look at 10.0.0.5") || strings.Contains(seen, "10.0.0.10") {
		t.Error(seen)
	}
}

func TestTheOperatorsOwnVersion(t *testing.T) {
	w, ws := withAgent(t)
	addAI(t, w)
	ctx := t.Context()
	must(t, ws.SetMode(ctx, app.Plan))
	w.AI.Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`).Says("Fine.")
	must(t, ws.Say(ctx, "", "scan it"))
	v := until(t, ws, asks)
	c, err := ws.Check(ctx, app.OwnCommand, nil, "nmap -p 22 10.0.0.5")
	must(t, err)
	must(t, ws.Start(ctx, c.InsteadOf(v.Step.ID), "", true))
	v = until(t, ws, func(v app.AgentView) bool { return v.Asks != nil })
	must(t, ws.Share(v.Asks, true, false))
	until(t, ws, still)
	ran := strings.Join(w.Started(), "\n")
	if !strings.Contains(ran, "nmap -p 22 10.0.0.5") || strings.Contains(ran, "-sV") {
		t.Error(ran)
	}
	if !strings.Contains(w.AI.Sent(), "their own version") {
		t.Error("the agent does not know")
	}
}

func TestChoicesStartCareful(t *testing.T) {
	w := apptest.New(t)
	c, err := w.App.AgentChoices()
	must(t, err)
	if !c.Ask || c.Aliases || c.Style != app.Styles[0] {
		t.Errorf("%+v", c)
	}
	must(t, w.App.SetAgentChoices(app.AgentChoices{Style: app.Styles[1], Aliases: true, Ask: false}))
	if c, _ = w.App.AgentChoices(); c.Ask || !c.Aliases || c.Style != app.Styles[1] {
		t.Errorf("%+v", c)
	}
}

func TestSwitchingTheModeStopsTheAgent(t *testing.T) {
	w, ws := withAgent(t)
	addAI(t, w)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	must(t, ws.SetMode(ctx, app.Plan))
	w.AI.Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"to see"}`)
	must(t, ws.Say(ctx, "", "scan it"))
	until(t, ws, asks)
	must(t, ws.SetMode(ctx, app.Learn))
	if v := ws.Agent(); v.Busy || ws.Mode() != app.Learn || ws.Busy() != 0 {
		t.Errorf("%+v, %d busy", v, ws.Busy())
	}
}
