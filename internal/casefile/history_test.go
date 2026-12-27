package casefile

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHistoryLeavesOutTheStepsInBetween(t *testing.T) {
	c := newCase(t)
	id, err := c.AddAction(ctx, NewAction{Actor: "operator", Kind: "service_scan", Command: "nmap 10.0.0.5", State: StateQueued, Risk: "active", ToolsHost: ThisComputer})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []State{StateRunning, StateDone} {
		if err := c.MoveAction(ctx, "rogue", id, s, ""); err != nil {
			t.Fatal(err)
		}
	}
	list, err := c.History(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 || list[0].Event != "action_done" || list[0].Number("action") != id || list[0].Actor != "rogue" || time.Since(list[0].At) > time.Minute {
		t.Errorf("%+v", list)
	}
	for _, e := range list {
		if slices.Contains(steps, e.Event) {
			t.Errorf("%s is a step in between", e.Event)
		}
	}
}

// The words of a note are in its evidence and nowhere else that lasts.
func TestNoteTextsGoWithTheirEvidence(t *testing.T) {
	c := newCase(t)
	e, err := c.AddEvidence(ctx, "operator", NewEvidence{Kind: Note, SearchText: "ask about the admin page"}, "f", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.NoteTexts(ctx); err != nil || got[e.ID()] != "ask about the admin page" {
		t.Fatalf("%v, %v", got, err)
	}
	if n := count(t, c, "SELECT count(*) FROM log WHERE details LIKE '%admin page%'"); n != 0 {
		t.Error("the log holds the words of a note")
	}
	if err := c.DeleteEvidence(ctx, e.Number, "operator", "private"); err != nil {
		t.Fatal(err)
	}
	if got, err := c.NoteTexts(ctx); err != nil || len(got) != 0 {
		t.Errorf("%v, %v", got, err)
	}
}

func TestCompareNeverSaysClosed(t *testing.T) {
	c := newCase(t)
	at := time.Now().Add(-10 * time.Hour)
	scan := func(hours int, seen ...ServiceSeen) string {
		t.Helper()
		n := saved(t, c, fmt.Sprint("f", hours))
		for i := range seen {
			seen[i].Host = "10.0.0.5"
			if seen[i].Protocol == "" {
				seen[i].Protocol = "tcp"
			}
		}
		if err := c.Record(ctx, n, Facts{SeenAt: at.Add(time.Duration(hours) * time.Hour), Services: seen}); err != nil {
			t.Fatal(err)
		}
		return evidenceID(n)
	}
	port := func(n int, s PortState, version string) ServiceSeen {
		return ServiceSeen{Port: n, State: s, Product: "x", Version: version}
	}
	third := scan(3, port(22, PortOpen, "1"), port(80, PortClosed, ""), port(443, PortNotTested, ""), port(8080, PortOpen, "2"), port(9000, PortOpen, "1"))
	first := scan(1, port(22, PortOpen, "1"), port(80, PortOpen, ""), port(443, PortOpen, "1"), port(3306, PortOpen, ""), port(8080, PortOpen, "1"), port(5000, PortClosed, ""), port(9000, PortNotTested, ""))
	udp := scan(2, ServiceSeen{Port: 53, Protocol: "udp", State: PortOpen})

	all, err := c.Scans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, s := range all {
		order = append(order, s.Evidence)
	}
	if !slices.Equal(order, []string{first, udp, third}) { // by when it was seen, not when it was saved
		t.Fatalf("%v", order)
	}
	earlier := Earlier(all, all[2])
	if len(earlier) != 1 || earlier[0].Evidence != first { // the UDP scan says nothing about TCP
		t.Fatalf("%+v", earlier)
	}
	got := map[int]string{}
	for _, p := range Compare(earlier[0], all[2]) {
		got[p.Port().Port] = p.What
	}
	want := map[int]string{22: Same, 80: Different, 443: NotTested, 3306: Missing, 8080: Different, 9000: New}
	for p, what := range want {
		if got[p] != what {
			t.Errorf("port %d is %q, want %q", p, got[p], what)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%v", got)
	}
}

func TestScanThatSawNothing(t *testing.T) {
	c := newCase(t)
	run := func(state State, cut bool, seen ...ServiceSeen) {
		t.Helper()
		id, err := c.AddAction(ctx, NewAction{Actor: "operator", Kind: "service_scan", Command: "nmap 10.0.0.5", State: StateQueued, Risk: "active", ToolsHost: ThisComputer, Fields: map[string]string{"target": "10.0.0.5"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.MoveAction(ctx, "rogue", id, StateRunning, ""); err != nil {
			t.Fatal(err)
		}
		e, err := c.AddEvidence(ctx, "rogue", NewEvidence{Kind: Output, Action: id, Incomplete: cut}, fmt.Sprint("f", id), strings.Repeat("a", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Record(ctx, e.Number, Facts{Assets: []Seen{{HostAsset, "10.0.0.5"}}, Services: seen}); err != nil {
			t.Fatal(err)
		}
		if err := c.MoveAction(ctx, "rogue", id, state, "x"); err != nil {
			t.Fatal(err)
		}
	}
	run(StateDone, false, ServiceSeen{Host: "10.0.0.5", Port: 22, Protocol: "tcp", State: PortOpen})
	run(StateFailed, false)
	run(StateDone, true)
	run(StateDone, false)
	all, err := c.Scans(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("%+v, %v", all, err)
	}
	if got := Compare(all[0], all[1]); len(got) != 1 || got[0].What != Missing || got[0].Port().Port != 22 {
		t.Errorf("%+v", got)
	}
}
