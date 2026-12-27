package casefile

import "testing"

func TestTicksAreAPersonsOwn(t *testing.T) {
	c := newCase(t)
	tick := Tick{Target: "10.0.0.5", Item: "passwords", Skipped: true, Reason: " not allowed "}
	for _, who := range []string{"agent", ""} {
		if c.Tick(ctx, who, tick) == nil || c.Untick(ctx, who, "10.0.0.5", "passwords") == nil {
			t.Errorf("%q decided", who)
		}
	}
	if err := c.Tick(ctx, "operator", Tick{Target: "10.0.0.5", Item: "passwords", Reason: "  "}); err == nil {
		t.Error("ticked without a reason")
	}
	if err := c.Tick(ctx, "operator", tick); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Ticks(ctx, "10.0.0.5"); err != nil || len(got) != 1 || !got[0].Skipped || got[0].Reason != "not allowed" || got[0].Who != "operator" {
		t.Fatalf("%+v, %v", got, err)
	}
	tick.Skipped, tick.Reason = false, "tried by hand"
	if err := c.Tick(ctx, "operator", tick); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Ticks(ctx, "10.0.0.5"); len(got) != 1 || got[0].Skipped {
		t.Errorf("%+v", got)
	}
	if err := c.Untick(ctx, "operator", "10.0.0.5", "passwords"); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Ticks(ctx, "10.0.0.5"); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	if err := c.Untick(ctx, "operator", "10.0.0.5", "passwords"); err == nil {
		t.Error("took back nothing")
	}
	if n := count(t, c, "SELECT count(*) FROM log WHERE event LIKE 'checklist_%'"); n != 3 {
		t.Errorf("%d entries in the log", n)
	}
	if n := count(t, c, "SELECT count(*) FROM assets"); n != 0 {
		t.Error("ticking made up something that was seen")
	}
}
