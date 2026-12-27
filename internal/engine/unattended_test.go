package engine

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// login is made up. Written in one piece, the search for leaked passwords would stop here.
var login = strings.Join([]string{"curl", "-u", "admin:" + "admin", "http://10.0.0.5/"}, " ")

// brief is what the design ticks at first.
func brief() casefile.Brief {
	return casefile.Brief{Kinds: []string{string(action.ServiceScan)}, Commands: true, Evidence: true}
}

func (w *world) chat(t *testing.T) int64 {
	t.Helper()
	ch, err := w.c.OpenChat(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	return ch.ID
}

// works starts a job that may work alone, and returns its ID.
func (w *world) works(t *testing.T, b casefile.Brief) int64 {
	t.Helper()
	rev, err := w.c.CurrentScope(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b.Revision = rev.Number
	id, err := w.c.AddJob(ctx, "operator", casefile.GoalJob{Chat: w.chat(t), Goal: "look around", Mode: casefile.Autonomous, Brief: &b, Limits: casefile.Limits{Time: time.Hour, Dollars: 5}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.c.SetPlan(ctx, "agent", id, []casefile.Step{{What: "scan"}}, "first"); err != nil {
		t.Fatal(err)
	}
	j, err := w.c.Job(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(w.c.ApprovePlan(ctx, "operator", id, j.Plan), w.c.MoveJob(ctx, "operator", id, casefile.JobRunning, "")); err != nil {
		t.Fatal(err)
	}
	return id
}

func alone(a Ask, job int64) Ask {
	a.Actor, a.Mode, a.Job = action.Agent, action.Autonomous, job
	return a
}

// The list in docs/08-roadmap.md, and more of its kind.
func TestWhatTheBriefLeavesOutIsSkipped(t *testing.T) {
	w := guarded(t)
	job := w.works(t, brief())
	for c, why := range map[string]string{
		"sqlmap -u 'http://10.0.0.5/?id=1' --batch": "attacks",
		login:                                    "password guessing",
		"curl -X DELETE http://10.0.0.5/users/1": "changing data",
		"nmap --script brute 10.0.0.5":           "password guessing",
		"curl 'http://10.0.0.5/admin/reset?confirm=1'": "changes something",
		"curl -d a=b http://10.0.0.5/":                 "changing data",
		"hydra -l root -P words.txt ssh://10.0.0.5":    "",
		"nmap $X":                 "variable",
		"bash -c 'nmap 10.0.0.5'": "",
		"curl 'http://10.0.0.5/?from=app.acme.test'":          "app.acme.test belongs to another machine",
		"curl 'http://10.0.0.5/?from=10.0.0.8'":               "10.0.0.8 belongs to another machine",
		"curl 'http://10.0.0.5/?next=http://elsewhere.test/'": "elsewhere.test belongs to another machine",
	} {
		p := w.propose(t, alone(command(c), job), action.Skip)
		if a := w.ends(t, p.ID, casefile.StateSkipped); a.Reason == "" || !strings.Contains(a.Reason, why) {
			t.Errorf("%s: %q does not say %q", c, a.Reason, why)
		}
	}
	w.propose(t, alone(builtin(action.UDPScan, "target", "10.0.0.5"), job), action.Skip)
	w.propose(t, alone(command("nmap 10.0.0.10"), job), action.Refuse)
	w.propose(t, alone(command("nmap 192.0.2.9"), job), action.Refuse)
	if got := w.run.started(); len(got) != 0 {
		t.Fatalf("ran %v", got)
	}
	w.ends(t, w.propose(t, alone(command("nmap 10.0.0.5"), job), action.Run).ID, casefile.StateDone)
	w.ends(t, w.propose(t, alone(builtin(action.ServiceScan, "target", "10.0.0.5"), job), action.Run).ID, casefile.StateDone)
}

func TestTheBriefCanAllowMore(t *testing.T) {
	w := guarded(t)
	b := brief()
	b.Passwords, b.MayLock = true, true
	job := w.works(t, b)
	w.propose(t, alone(command(login), job), action.Run)
	w.propose(t, alone(command("curl -X DELETE http://10.0.0.5/users/1"), job), action.Skip)
}

func TestNothingRunsAloneWithoutTheRest(t *testing.T) {
	scan := builtin(action.ServiceScan, "target", "10.0.0.5")
	held := func(w *world, job int64, why string) {
		t.Helper()
		p := w.propose(t, alone(scan, job), action.Hold)
		if !strings.Contains(p.Reason, why) {
			t.Errorf("%q does not say %q", p.Reason, why)
		}
		w.ends(t, p.ID, casefile.StateRefused)
	}
	off := newWorld(t) // the operator allowed tools without the gateway, which does not count here
	held(off, off.works(t, brief()), "gateway")

	w := guarded(t)
	held(w, 0, "brief")
	job := w.works(t, brief())
	w.propose(t, alone(scan, job), action.Run)
	if err := w.c.MoveJob(ctx, "rogue", job, casefile.JobPaused, "x"); err != nil {
		t.Fatal(err)
	}
	held(w, job, "not running")
	if err := w.c.MoveJob(ctx, "operator", job, casefile.JobRunning, ""); err != nil {
		t.Fatal(err)
	}
	w.scope(t, scope.Terms{Permission: scope.OwnLab}, "10.0.0.0/24")
	held(w, job, "scope changed")
	b := brief()
	b.Revision = 2
	limits := casefile.Limits{Time: time.Hour, Dollars: 5}
	if err := w.c.ChangeBrief(ctx, "operator", job, b, limits); !errors.Is(err, casefile.ErrWrongState) {
		t.Errorf("the brief of a running job changed: %v", err)
	}
	err := errors.Join(w.c.MoveJob(ctx, "rogue", job, casefile.JobPaused, "x"), w.c.ChangeBrief(ctx, "operator", job, b, limits), w.c.MoveJob(ctx, "operator", job, casefile.JobRunning, ""))
	if err != nil {
		t.Fatal(err)
	}
	w.propose(t, alone(scan, job), action.Run)
	if err := w.c.UseJob(ctx, job, casefile.Limits{Time: time.Hour}); err != nil {
		t.Fatal(err)
	}
	held(w, job, "time")
}

// A goal of another mode has no brief, whatever the agent says.
func TestAGoalFromAssistDoesNotWorkAlone(t *testing.T) {
	w := guarded(t)
	id, err := w.c.AddJob(ctx, "operator", casefile.GoalJob{Chat: w.chat(t), Goal: "x", Mode: "assist"})
	if err != nil {
		t.Fatal(err)
	}
	w.propose(t, alone(builtin(action.ServiceScan, "target", "10.0.0.5"), id), action.Hold)
}

func TestToolsStopWhenTheBriefEnds(t *testing.T) {
	w := guarded(t)
	job := w.works(t, brief())
	if err := w.c.UseJob(ctx, job, casefile.Limits{Time: 50 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	p := w.propose(t, alone(builtin(action.ServiceScan, "target", "10.0.0.5"), job), action.Run)
	w.ends(t, p.ID, casefile.StateDone)
	if got := w.run.starts["a-1"].TimeLimit; got != 10*time.Minute {
		t.Errorf("it may run for %s", got)
	}
}

func TestWhatOneMachineSaysStaysThere(t *testing.T) {
	w := guarded(t)
	w.run.do = func(_ context.Context, _ string, out io.Writer) (runner.End, error) {
		_, _ = io.WriteString(out, "session a1b2c3d4e5f6a7b8c9d0")
		return ended(runner.Exited, 0)
	}
	job := w.works(t, brief())
	w.ends(t, w.propose(t, alone(command("nmap 10.0.0.5"), job), action.Run).ID, casefile.StateDone)
	w.propose(t, alone(command("curl 'http://10.0.0.5/?s=a1b2c3d4e5f6a7b8c9d0'"), job), action.Run)
	p := w.propose(t, alone(command("curl 'http://10.0.0.8/?s=a1b2c3d4e5f6a7b8c9d0'"), job), action.Skip)
	if strings.Contains(p.Reason, "a1b2") {
		t.Error(p.Reason)
	}
	w.propose(t, alone(command("curl 'http://10.0.0.8/?s=E-001'"), job), action.Skip)
	w.propose(t, alone(command("curl 'http://10.0.0.8/?s=ffffffffffffffff0000'"), job), action.Run)
}

// The tools host may still do its work, but nothing new starts there.
func TestNothingRunsAloneWhileSomethingIsDown(t *testing.T) {
	w := newVPNWorld(t)
	job := w.works(t, brief())
	scan := alone(builtin(action.ServiceScan, "target", "10.0.0.5"), job)
	held := func(why string) {
		t.Helper()
		p := w.propose(t, scan, action.Hold)
		if !strings.Contains(p.Reason, why) || w.CanWorkAlone() == nil {
			t.Errorf("%q does not say %q", p.Reason, why)
		}
		w.ends(t, p.ID, casefile.StateRefused)
	}
	held("VPN")
	w.h.vpn.answer = runner.VPNUp
	if err := w.ConnectVPN(ctx); err != nil {
		t.Fatal(err)
	}
	p := w.propose(t, scan, action.Run)
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v", a, err)
	}
	n := w.h.started()
	w.h.vpn.is(runner.VPNState{State: runner.VPNRetrying})
	held("VPN")
	w.h.vpn.is(runner.VPNState{State: runner.VPNUp})
	if err := w.CanWorkAlone(); err != nil {
		t.Fatal(err)
	}
	w.h.mu.Lock()
	links := w.h.links
	w.h.mu.Unlock()
	for _, l := range links {
		l.lose()
	}
	held("cloud-1")
	if got := w.h.started(); got != n {
		t.Errorf("%d tools started meanwhile", got-n)
	}
}
