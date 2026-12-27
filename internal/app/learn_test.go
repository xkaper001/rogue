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

var myLab = app.Target{Name: "10.0.0.5", Kind: app.HostTarget, State: app.InScope}

func learning(t *testing.T) (*apptest.World, *app.Workspace) {
	t.Helper()
	w, ws := withAgent(t, "10.0.0.10")
	must(t, ws.SetMode(t.Context(), app.Learn))
	must(t, ws.StartLesson(t.Context(), "first-scan", myLab, false))
	return w, ws
}

func lesson(t *testing.T, ws *app.Workspace) app.LessonNow {
	t.Helper()
	s, err := ws.Load(t.Context())
	must(t, err)
	if s.Lesson == nil {
		t.Fatal("there is no lesson")
	}
	return *s.Lesson
}

func pick(t *testing.T, ws *app.Workspace, text string) {
	t.Helper()
	l := lesson(t, ws)
	for i, c := range l.Choices {
		if strings.Contains(c, text) {
			must(t, ws.Choose(t.Context(), l.StepID, i))
			return
		}
	}
	t.Fatalf("no answer %q in %q", text, l.Choices)
}

func do(t *testing.T, ws *app.Workspace, kind string, fields map[string]string) {
	t.Helper()
	c, err := ws.Check(t.Context(), kind, fields, "")
	must(t, err)
	must(t, ws.Start(t.Context(), c, "", false))
	for end := time.Now().Add(10 * time.Second); ws.Busy() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it never ended")
		}
	}
}

// The first lesson without an AI, against the four saved results that
// docs/13-lessons.md asks for.
func TestTheFirstLessonWithoutAnAI(t *testing.T) {
	for name, x := range map[string]struct {
		ports []string
		says  string // about the service
	}{
		"a web server": {[]string{"80 http nginx"}, `the scan says "nginx"`},
		"not sure":     {[]string{"9999 unknown "}, `the scan says "unknown"`},
		"several":      {[]string{"22 ssh OpenSSH", "80 http nginx"}, `Beside port 22, the scan says "OpenSSH"`},
		"none":         {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w, ws := learning(t)
			w.Answer("nmap", apptest.NmapXML("10.0.0.5", x.ports...))
			pick(t, ws, "allowed to test")
			pick(t, ws, "Service scan")
			l := lesson(t, ws)
			kind, fields := l.Fields()
			if l.Step != 3 || kind != "service_scan" || fields["target"] != "10.0.0.5" || !strings.Contains(l.Said[1].Text, "Permission comes first") {
				t.Fatalf("%+v", l)
			}
			pick(t, ws, "10.0.0.5")
			if l = lesson(t, ws); l.Waits == "" || len(w.Started()) != 0 {
				t.Fatalf("%+v, ran %q", l, w.Started())
			}
			do(t, ws, kind, fields)
			if l = lesson(t, ws); x.ports == nil {
				if !strings.Contains(l.Say, "no open ports") {
					t.Fatalf("%+v", l)
				}
				kind, fields = l.Fields()
				do(t, ws, kind, fields)
			} else {
				if !strings.Contains(l.Say, "as E-001") {
					t.Fatalf("%+v", l)
				}
				port, _, _ := strings.Cut(x.ports[0], " ")
				pick(t, ws, port)
				if l = lesson(t, ws); !strings.Contains(l.Say, x.says) {
					t.Errorf("%s", l.Say)
				}
				pick(t, ws, "page check")
			}
			l = lesson(t, ws)
			if !l.NeedNote || !strings.Contains(l.Draft, "10.0.0.5") {
				t.Fatalf("%+v", l)
			}
			if _, err := ws.SaveNote(t.Context(), l.Draft); err != nil {
				t.Fatal(err)
			}
			if l = lesson(t, ws); !l.Over || l.Recap == "" || l.Harder != "coached" {
				t.Fatalf("%+v", l)
			}
			list, err := w.App.Lessons()
			must(t, err)
			if len(list) != 10 || list[2].State != "done alone" || list[2].Soon || !list[0].Soon {
				t.Errorf("%+v", list)
			}
			b, err := os.ReadFile(filepath.Join(os.Getenv("ROGUE_HOME"), "learner.json"))
			if err != nil || strings.Contains(string(b), "10.0.0") {
				t.Errorf("%s %v", b, err)
			}
		})
	}
}

func TestLessonsOnlyWhereOneMayPractise(t *testing.T) {
	w := apptest.New(t)
	for permission, want := range map[string]string{"client": "belongs to a client", "none": "nobody has said"} {
		d := app.Draft{Name: "x-" + permission, Permission: permission, Reference: "A-1", Targets: rules("10.0.0.5")}
		for _, p := range app.Permissions {
			if strings.Contains(p.Value, permission) || permission == "none" && strings.Contains(p.Label, "don't have") {
				d.Permission = p.Value
			}
		}
		ws := w.Workspace(t, d)
		t.Cleanup(func() { _ = ws.Close() })
		if err := ws.StartLesson(t.Context(), "first-scan", myLab, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", permission, err)
		}
	}
	_, ws := withAgent(t, "10.0.0.10")
	for _, x := range []app.Target{{Name: "10.0.0.10", Kind: app.HostTarget, State: app.Excluded}, {Name: "10.0.0.0/24", Kind: app.RangeTarget, State: app.InScope}, {Name: "a.test", Kind: app.NameTarget, State: app.InScope}} {
		if ws.StartLesson(t.Context(), "first-scan", x, false) == nil {
			t.Errorf("%s was taken", x.Name)
		}
	}
	if ws.StartLesson(t.Context(), "full-test", myLab, false) == nil {
		t.Error("a lesson that does not exist was started")
	}
}

func TestTheCoachWithAnAI(t *testing.T) {
	w, ws := learning(t)
	addAI(t, w)
	must(t, w.App.SetLevel(t.Context(), ws, "coached"))
	if l := lesson(t, ws); len(l.Choices) != 0 || l.Level != "coached" {
		t.Fatalf("%+v", l)
	}
	// Rogue knows some answers itself, and asks the AI about the rest.
	w.AI.Does("judge", `{"right":false,"reply":"Good to know, but look at who owns it."}`)
	must(t, ws.AnswerCoach(t.Context(), "Is it running?"))
	if l := lesson(t, ws); l.StepID != "permission" || l.Said[1].Text != "Good to know, but look at who owns it." {
		t.Fatalf("%+v", l)
	}
	w.AI.Does("judge", `{"right":true,"reply":"Exactly."}`)
	must(t, ws.AnswerCoach(t.Context(), "Did the boss sign the paper"))
	must(t, ws.AnswerCoach(t.Context(), "a service scan"))
	if l := lesson(t, ws); l.StepID != "run" || w.AI.Requests() != 2 || l.Action != nil {
		t.Fatalf("%+v", l)
	}
	// If the AI fails, the choices help.
	w.AI.Says("I think so")
	if err := ws.AnswerCoach(t.Context(), "the thing"); err == nil {
		t.Error("nobody said that the AI gave no judgement")
	}
	if l := lesson(t, ws); l.StepID != "run" || len(l.Choices) != 2 {
		t.Fatalf("%+v", l)
	}
	// The agent coaches in the chat, and only suggests.
	w.AI.Does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"x"}`).Says("What do you notice?")
	must(t, ws.Say(t.Context(), "10.0.0.5", "teach me this"))
	until(t, ws, still)
	if len(w.Started()) != 0 || !strings.Contains(w.AI.Sent(), "Level: ask open questions") {
		t.Errorf("ran %q", w.Started())
	}
}

func TestALearnerStaysInScope(t *testing.T) {
	w, ws := learning(t)
	for _, command := range []string{"nmap -sV 192.0.2.7", "nmap -sV 10.0.0.10"} {
		c, err := ws.Check(t.Context(), app.OwnCommand, nil, command)
		must(t, err)
		if c.Answer != app.Refused || c.Reason == "" {
			t.Errorf("%s: %+v", command, c)
		}
		if ws.Start(t.Context(), c, "192.0.2.7", true) == nil {
			t.Errorf("%s ran", command)
		}
	}
	// What was allowed in Direct is asked again in Learn.
	must(t, ws.SetMode(t.Context(), app.Direct))
	c, err := ws.Check(t.Context(), app.OwnCommand, nil, "nmap -sV 192.0.2.7")
	if err != nil || c.Answer != app.TypeHost {
		t.Errorf("%+v %v", c, err)
	}
	if len(w.Started()) != 0 {
		t.Error(w.Started())
	}
}

func TestChangingModesKeepsTheLesson(t *testing.T) {
	w, ws := learning(t)
	defer w.Hold()()
	c, err := ws.Check(t.Context(), app.OwnCommand, nil, "nmap -sV 10.0.0.5")
	must(t, err)
	must(t, ws.Start(t.Context(), c, "", true))
	for end := time.Now().Add(10 * time.Second); len(w.Started()) == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	pick(t, ws, "allowed to test")
	for _, mode := range []string{app.Direct, app.Assist, app.Learn} {
		must(t, ws.SetMode(t.Context(), mode))
		if l := lesson(t, ws); ws.Mode() != mode || l.StepID != "choose" {
			t.Errorf("%s: %+v", mode, l)
		}
		if ws.Busy() != 1 {
			t.Errorf("%s: the running scan stopped", mode)
		}
	}
	if ws.SetMode(t.Context(), "Something else") == nil {
		t.Error("a mode that does not exist was taken")
	}
	folder := ws.Folder()
	must(t, ws.Close())
	again, err := w.App.Open(t.Context(), folder)
	must(t, err)
	defer again.Close()
	if l := lesson(t, again); again.Mode() != app.Learn || l.StepID != "choose" {
		t.Errorf("%+v", l)
	}
	must(t, again.StartLesson(t.Context(), "first-scan", myLab, false))
	if l := lesson(t, again); l.StepID != "choose" {
		t.Error("going on started again")
	}
	must(t, again.StartLesson(t.Context(), "first-scan", myLab, true))
	if l := lesson(t, again); l.StepID != "permission" {
		t.Error("it did not start again")
	}
	must(t, again.LeaveLesson())
	if s, err := again.Load(t.Context()); err != nil || s.Lesson != nil {
		t.Error("the lesson is still there", err)
	}
}

func TestTheLearnersFile(t *testing.T) {
	w, ws := learning(t)
	must(t, ws.Hint(t.Context()))
	must(t, ws.ShowMe(t.Context()))
	for range 7 {
		must(t, ws.SkipStep(t.Context()))
	}
	l, err := w.App.Learner()
	must(t, err)
	if len(l.Skills) != 2 || l.Skills[0].State != "introduced" || !strings.Contains(l.Again, "1 of its steps") {
		t.Errorf("%+v", l)
	}
	about, first, err := w.App.FirstTime("service_scan")
	if err != nil || !first || about.Sends == "" {
		t.Error(about, first, err)
	}
	if first, err := w.App.ExamNotice(); err != nil || !first {
		t.Error(first, err)
	}
	if first, _ := w.App.ExamNotice(); first {
		t.Error("exams are mentioned twice")
	}
	must(t, w.App.Told("service_scan"))
	if _, first, _ := w.App.FirstTime("service_scan"); first {
		t.Error("it is explained twice")
	}
	to := filepath.Join(t.TempDir(), "me.json")
	if got, err := w.App.ExportLearner(to); err != nil || got != to {
		t.Error(got, err)
	}
	if _, err := w.App.ExportLearner(to); err == nil {
		t.Error("the export replaced a file")
	}
	must(t, w.App.SetLevel(t.Context(), nil, "challenge"))
	must(t, w.App.OfferLevels(false))
	must(t, w.App.ForgetLearner())
	if l, err := w.App.Learner(); err != nil || len(l.Skills) != 0 || l.Level != "challenge" {
		t.Errorf("%+v %v", l, err)
	}
}

func TestTheModeOfNewWorkspaces(t *testing.T) {
	w := apptest.New(t)
	if w.App.StartMode() != app.Direct || w.App.SetStartMode("Something else") == nil {
		t.Error(w.App.StartMode())
	}
	must(t, w.App.SetStartMode(app.Learn))
	ws := w.Workspace(t, app.Draft{Name: "lab", Targets: rules("10.0.0.5")})
	defer ws.Close()
	if ws.Mode() != app.Learn {
		t.Error(ws.Mode())
	}

	// Where nothing can work alone, the nearest mode takes its place.
	must(t, w.App.SetStartMode(app.Autonomous))
	alone := w.Workspace(t, app.Draft{Name: "lab2", Targets: rules("10.0.0.5")})
	defer alone.Close()
	if alone.Mode() != app.Assist {
		t.Error(alone.Mode())
	}
}
