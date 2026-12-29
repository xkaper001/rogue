package ui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const flagGoal = "Get the flag on 10.0.0.5: find a way in, read the flag and show me where it was. Stay inside the scope."

// none checks that the agent has no goal and that nothing was sent anywhere.
func (d *driver) none(what string) {
	d.t.Helper()
	s, err := d.m.work.ws.Load(d.t.Context())
	if err != nil {
		d.t.Fatal(err)
	}
	if s.Work != nil || d.world.AI.Requests() > 0 || len(d.world.Started()) > 0 {
		d.t.Fatalf("%s set a goal: %+v, %d requests, ran %q", what, s.Work, d.world.AI.Requests(), d.world.Started())
	}
}

const flagPlan = `{"steps":[{"what":"Service scan","why":"see what runs"},{"what":"Read the flag"}]}`

func TestTheFlagInAssist(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.assist()
		d.sees("g get the flag, or give another goal")
		d.press("g")
		d.sees("What should the agent do?", "Get the flag", "Write my own goal")
		d.none("the choice")
		d.picture("goal-choice")
		d.press("esc")
		d.none("closing the choice")
		if len(d.m.popups) != 0 {
			t.Fatal("something is still open")
		}
		d.press("g", "enter")
		d.sees("All of it, as the agent gets it:", flagGoal, "Nothing is sent to a target before you approve it.")
		d.none("opening the field")
		d.picture("goal-flag")
		d.press("esc")
		d.none("esc in the field")

		// Long and strange text stays inside the window.
		d.press("g", "enter")
		d.m.Update(tea.PasteMsg{Content: strings.Repeat(" more\u202e words 漢字", 200) + " the end"})
		for _, s := range [][2]int{{60, 20}, {100, 30}, {160, 45}} {
			d.size(s[0], s[1])
			d.exact("a long goal")
			d.sees("the end", "enter plan it", "What should the agent do?")
		}
		if all := unstyled(strings.Join(d.m.top().(*goalPrompt).draw(d.m, 70)[4:], "\n")); strings.Contains(all, "\u202e") || !strings.Contains(all, `\u202e`) {
			t.Error("the whole goal does not show what is hidden in it")
		}
		d.press("esc")
		d.none("a long goal")

		// It can be changed, and Enter sets what is in the field and nothing else.
		d.press("g", "enter")
		d.write(" Be quiet.")
		d.sees(flagGoal + " Be quiet.")
		d.none("writing")
		d.world.AI.Does("propose_plan", flagPlan)
		d.press("enter")
		d.soon()
		if g := d.m.work.goal(); g == nil || g.Goal != flagGoal+" Be quiet." || g.State != "draft" {
			t.Fatalf("%+v", g)
		}
		if len(d.world.Started()) > 0 {
			t.Fatal("something ran before the plan was approved")
		}
		d.sees("Nothing has been sent yet.")
		d.hides("get the flag, or give another goal")

		// The next one ends this one, and says so.
		d.press("g", "enter")
		d.sees("This ends the goal there is now.")
		d.press("esc", "g", "down", "enter")
		d.sees("This ends the goal there is now.")
		d.hides("All of it")
		d.press("esc")
	})
}

func TestTheFlagInLearnAndDirect(t *testing.T) {
	for _, mode := range []string{app.Learn, app.Direct} {
		t.Run(mode, func(t *testing.T) {
			drive(t, func(t *testing.T, d *driver) {
				d.withAI()
				if mode == app.Learn {
					d.press("m", "up", "enter")
				}
				if d.m.work.snap.Mode != mode {
					t.Fatal(d.m.work.snap.Mode)
				}
				d.hides("get the flag") // it is never brought up here
				d.press("g", "enter")
				d.sees("Switch to Assist mode?")
				d.none("the question about the mode")
				d.press("n")
				d.none("a no")
				if d.m.work.snap.Mode != mode || len(d.m.popups) != 0 {
					t.Fatalf("%s after a no", d.m.work.snap.Mode)
				}
				d.press("g", "enter", "y")
				d.sees(flagGoal) // nobody chooses twice
				d.none("the switch")
				d.world.AI.Does("propose_plan", flagPlan)
				d.press("enter")
				d.soon()
				if g := d.m.work.goal(); g == nil || g.Goal != flagGoal {
					t.Fatalf("%+v", g)
				}
			})
		})
	}
}

func TestTheFlagInAutonomous(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		if err := d.m.work.ws.SetMode(t.Context(), app.Autonomous); err != nil {
			t.Fatal(err)
		}
		d.run(d.m.work.reload(d.m))
		d.settle()
		d.choose("10.0.0.5")
		d.sees("There is no brief yet.", "g get the flag, or give another goal")
		d.press("g")
		d.sees("What should it do?", flagGoal)
		d.safe("the brief")
		d.none("opening the brief")
		saved := func() string {
			t.Helper()
			b, err := d.m.work.ws.BriefDraft(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return b.Goal
		}
		d.press("esc")
		if saved() != "" {
			t.Errorf("esc saved %q", saved())
		}
		d.press("b")
		d.hides("Get the flag") // only g offers it
		d.press("esc", "g", "enter")
		d.sees("How long may it work?")
		if saved() != flagGoal {
			t.Errorf("the answer is %q", saved())
		}
		d.press("enter", "enter", "enter")
		d.sees("Ready to start", "Get the flag on 10.0.0.5")
		d.none("a brief that nobody started")

		// What the operator wrote stays, unless they choose this in search.
		b, err := d.m.work.ws.BriefDraft(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		b.Goal, b.Step = "Map it all", "goal"
		if err := d.m.work.ws.KeepBriefDraft(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		d.m.screen = d.m.work
		d.press("g")
		d.sees("Map it all")
		d.press("esc", "ctrl+k")
		d.write("get the flag")
		d.press("enter")
		d.sees(flagGoal)
		d.press("esc")
		if saved() != "Map it all" {
			t.Errorf("it is %q now", saved())
		}
		d.none("looking around")
	})
}

func TestTheFlagInSearch(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.assist()
		d.press("ctrl+k")
		d.write("flag")
		d.press("enter")
		d.sees(flagGoal)
		d.none("search")
		d.press("esc")
		d.choose("10.0.0.10") // it is excluded
		d.press("g", "enter")
		d.sees("Get the flag in this lab: ")
		if got := d.m.top().(*goalPrompt).field.value(); strings.Contains(got, "10.0.0.") {
			t.Errorf("it names a target: %q", got)
		}
		d.none("an excluded target")
	})
}

func TestNoFlagForOtherWork(t *testing.T) {
	for _, permission := range []string{"client", "none", "training"} {
		t.Run(permission, func(t *testing.T) {
			drive(t, func(t *testing.T, d *driver) {
				d.addAI()
				d.press("enter", "esc")
				x := app.NewDraft()
				x.Name, x.Permission, x.Reference, x.Targets = "acme", permission, "ACME-1", []app.Rule{{Value: "10.0.0.5"}}
				dir, err := d.world.App.Create(t.Context(), *x)
				if err != nil {
					t.Fatal(err)
				}
				d.exit()
				d.launch(dir)
				d.press("m", "down", "enter")
				if d.m.top() != nil {
					d.press("n")
				}
				if d.m.work.snap.Mode != app.Assist {
					t.Fatal(d.m.work.snap.Mode)
				}
				d.press("g")
				if permission == "training" {
					d.sees("Write my own goal")
					d.press("enter")
					d.sees(flagGoal)
					d.none("a training platform")
					return
				}
				d.sees("What should the agent do?", "Nothing is sent to a target before you approve it.")
				d.hides("flag", "Write my own goal")
				if got := d.m.top().(*prompt).field.value(); got != "" {
					t.Errorf("the field holds %q", got)
				}
				d.press("esc")
				d.hides("flag")
				d.press("ctrl+k")
				d.write("get the")
				d.hides("Get the flag")
				d.none(permission)
			})
		})
	}
}
