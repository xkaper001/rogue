package casefile

import (
	"strings"
	"testing"
	"time"
)

func saved(t *testing.T, c *Case, file string) int64 {
	t.Helper()
	e, err := c.AddEvidence(ctx, "rogue", NewEvidence{Kind: Output}, file, strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	return e.Number
}

func TestNewerObservationWins(t *testing.T) {
	c := newCase(t)
	now := time.Now()
	record := func(state PortState, at time.Time) int64 {
		t.Helper()
		n := saved(t, c, string(state)+at.String())
		if err := c.Record(ctx, n, Facts{SeenAt: at, Services: []ServiceSeen{{Host: "10.0.0.5", Port: 80, Protocol: "tcp", State: state, Product: "Apache"}}}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	check := func(want PortState) {
		t.Helper()
		if s, err := c.Services(ctx); err != nil || len(s) != 1 || s[0].State != want {
			t.Errorf("%+v, %v; want %s", s, err, want)
		}
	}
	record(PortOpen, now.Add(-time.Hour))
	closed := record(PortClosed, now)
	check(PortClosed)
	record(PortOpen, now.Add(-30*time.Minute)) // an older scan, imported late
	check(PortClosed)
	record(PortFiltered, now.Add(1000*time.Hour)) // a file that claims to be from the future
	check(PortFiltered)
	record(PortOpen, time.Time{})
	check(PortOpen) // still loses to nothing newer
	if got := count(t, c, "SELECT count(*) FROM service_observations"); got != 5 {
		t.Errorf("history has %d entries", got)
	}
	if err := c.DeleteEvidence(ctx, closed, "operator", "x"); err != nil {
		t.Fatal(err)
	}
	if got := count(t, c, "SELECT count(*) FROM service_observations"); got != 4 {
		t.Errorf("%d left", got)
	}
}

func TestRecordKeepsEverythingOrNothing(t *testing.T) {
	c := newCase(t)
	n := saved(t, c, "one")
	good := Facts{
		Pages:     []PageSeen{{Site: "http://a.test", URL: "http://a.test/x", Status: 200, Title: "Zebracorn", Technologies: []string{"nginx 1.18"}}},
		Leads:     []LeadSeen{{Site: "http://a.test", Title: "old", Severity: "high"}},
		Addresses: []AddressSeen{{"a.test", "203.0.113.5"}},
	}
	bad := good
	bad.Services = []ServiceSeen{{Host: "10.0.0.5", Port: 80, Protocol: "tcp", State: "weird"}}
	if err := c.Record(ctx, n, bad); err == nil {
		t.Error("an unknown state was saved")
	}
	if got := count(t, c, "SELECT count(*) FROM assets"); got != 0 {
		t.Errorf("%d assets stayed behind", got)
	}
	for range 2 { // the second time adds no second association
		if err := c.Record(ctx, n, good); err != nil {
			t.Fatal(err)
		}
	}
	if got := count(t, c, "SELECT count(*) FROM associations WHERE state = 'pending'"); got != 1 {
		t.Errorf("%d associations", got)
	}
	if hits, err := c.Search(ctx, "zebra"); err != nil || len(hits) == 0 {
		t.Errorf("%v, %v", hits, err)
	}
	if err := c.DeleteEvidence(ctx, n, "operator", "x"); err != nil {
		t.Fatal(err)
	}
	if hits, _ := c.Search(ctx, "zebra"); len(hits) != 0 {
		t.Errorf("%v", hits)
	}
	if err := c.Record(ctx, n, good); err == nil {
		t.Error("facts were recorded from deleted evidence")
	}
}

// A blocked port says nothing, so it does not hide what was seen before.
func TestNotTestedHidesNothing(t *testing.T) {
	c := newCase(t)
	now := time.Now()
	for i, state := range []PortState{PortOpen, PortNotTested} {
		at := now.Add(time.Duration(i-10) * time.Minute)
		if err := c.Record(ctx, saved(t, c, string(state)), Facts{SeenAt: at, Services: []ServiceSeen{{Host: "10.0.0.5", Port: 80, Protocol: "tcp", State: state}}}); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := c.Ports(ctx); err != nil || len(p) != 1 || p[0].State != PortOpen {
		t.Errorf("%+v, %v", p, err)
	}
}
