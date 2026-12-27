package method

import (
	"slices"
	"testing"
)

func check(t *testing.T, id string, f Facts) Result {
	t.Helper()
	i, ok := Find(id)
	if !ok {
		t.Fatalf("there is no item %s", id)
	}
	return i.Check(f)
}

func TestListsAreComplete(t *testing.T) {
	for _, l := range Lists {
		seen := map[string]bool{}
		for _, g := range l.Groups {
			for _, i := range g.Items {
				if i.ID == "" || i.Title == "" || i.Means == "" || seen[i.ID] || i.ByHand() != (i.Tick == "") {
					t.Errorf("%s: %+v", l.Name, i)
				}
				seen[i.ID] = true
			}
		}
	}
	if n := len(Lists[0].Groups[0].Items) + len(Lists[0].Groups[1].Items) + len(Lists[0].Groups[2].Items) + len(Lists[0].Groups[3].Items); n != 13 {
		t.Errorf("%d network items", n)
	}
}

// An empty case proves nothing at all.
func TestNothingIsProvedByNothing(t *testing.T) {
	for _, l := range Lists {
		for _, g := range l.Groups {
			for _, i := range g.Items {
				if r := i.Check(Facts{}); r.Done || r.Proof != "" {
					t.Errorf("%s: %+v", i.ID, r)
				}
			}
		}
	}
}

func TestCheck(t *testing.T) {
	ports := []Port{
		{Name: "22/tcp", Product: "OpenSSH 9.6", Evidence: "E-001"},
		{Name: "80/tcp", Product: "nginx", Evidence: "E-001", Web: true, Print: "E-002", Looked: "E-002"},
		{Name: "8080/tcp", Evidence: "E-001", Web: true, Looked: "F-001"},
	}
	f := Facts{Scan: "E-001", Ports: ports, Issues: "E-003", Leads: 1, Findings: []Finding{{"F-001", true, true}, {"F-002", false, false}}}
	for id, want := range map[string]Result{
		"scan":         {Done: true, Proof: "E-001"},
		"all_ports":    {Now: "not yet"},
		"versions":     {Now: "2 of 3", Left: []string{"8080/tcp not identified"}},
		"web_servers":  {Now: "1 of 2", Left: []string{"8080/tcp not identified"}},
		"every_port":   {Now: "2 of 3", Left: []string{"22/tcp OpenSSH 9.6"}},
		"confirmed":    {Now: "1 of 2", Left: []string{"F-002"}},
		"evidence":     {Now: "1 of 2", Left: []string{"F-002"}},
		"passwords":    {},
		"known_issues": {Now: "1 waiting"},
	} {
		got := check(t, id, f)
		if got.Done != want.Done || got.Proof != want.Proof || got.Now != want.Now || want.Left != nil && !slices.Equal(got.Left, want.Left) {
			t.Errorf("%s: %+v, want %+v", id, got, want)
		}
	}
	f.Leads, f.Ports, f.Findings = 0, ports[1:2], f.Findings[:1]
	for _, id := range []string{"known_issues", "versions", "web_servers", "every_port", "confirmed", "evidence"} {
		if r := check(t, id, f); !r.Done || r.Proof == "" {
			t.Errorf("%s: %+v", id, r)
		}
	}
}
