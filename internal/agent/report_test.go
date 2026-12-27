package agent

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
)

func (o *office) finding(t *testing.T, title string, confirm bool) {
	t.Helper()
	f := casefile.FindingText{Title: title, Summary: "About " + title, Severity: "low", Host: "10.0.0.5", Evidence: []int64{1}}
	n, err := o.Case().AddFinding(t.Context(), "operator", f)
	if err != nil {
		t.Fatal(err)
	}
	if confirm {
		if err := o.Case().MoveFinding(t.Context(), "operator", n, casefile.Confirmed, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheFirstDraftOfAReport(t *testing.T) {
	o := newOffice(t)
	o.settings.Aliases = true
	o.evidence("x", &casefile.Facts{Services: []casefile.ServiceSeen{seen("10.0.0.5", 22, "OpenSSH"), seen("10.0.0.10", 23, "secret telnet")}})
	o.finding(t, "Old SSH", true)
	o.finding(t, "Only a guess", false)
	o.finding(t, "Seen on 10.0.0.10 too", true)
	o.model.does("write_report_draft", `{"summary":"We tested HOST-2.","method":"By hand.\n\n- one"}`)
	n, err := o.DraftReport(t.Context())
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	list, err := o.Case().Reports(t.Context())
	if err != nil || len(list) != 1 || list[0].Who != "agent" || list[0].Text.Summary != "We tested 10.0.0.5." || list[0].Text.Method != "By hand.\n\n- one" {
		t.Fatalf("%+v, %v", list, err)
	}
	q := o.model.sent()[0]
	got := all(q)
	for _, hidden := range []string{"10.0.0.5", "10.0.0.10", "secret telnet", "Only a guess", "Seen on"} {
		if strings.Contains(got, hidden) {
			t.Errorf("the AI saw %q:\n%s", hidden, got)
		}
	}
	for _, want := range []string{"HOST-2", "Old SSH", "OpenSSH"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if len(q.Tools) != 1 || q.Tools[0].Name != "write_report_draft" {
		t.Errorf("%+v", q.Tools)
	}
}

// Whatever the model answers, what a person wrote and decided stays as it is.
func TestTheDraftChangesNothingOfAPerson(t *testing.T) {
	o := newOffice(t)
	ctx := t.Context()
	o.evidence("x", &casefile.Facts{Services: []casefile.ServiceSeen{seen("10.0.0.5", 22, "OpenSSH")}})
	o.finding(t, "Old SSH", true)
	o.finding(t, "Only a guess", false)
	mine := casefile.ReportText{Title: "Mine", Summary: "My words"}
	if _, err := o.Case().SaveReport(ctx, "operator", mine); err != nil {
		t.Fatal(err)
	}
	later := casefile.ReportText{Title: "Mine", Summary: "Not saved yet"}
	if err := o.Case().SaveReportDraft(ctx, later); err != nil {
		t.Fatal(err)
	}
	before, err := o.Case().Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	good := `{"summary":"Its words","method":"m"`
	for name, call := range map[string][2]string{
		"another tool":       {"shell", shell("nmap 10.0.0.5")},
		"a finding":          {"propose_finding", `{"title":"x","summary":"y","severity":"high","evidence":["E-001"]}`},
		"a made-up tool":     {"export_report", `{}`},
		"no text":            {"write_report_draft", `{"summary":"","method":""}`},
		"not JSON":           {"write_report_draft", `summary`},
		"control characters": {"write_report_draft", `{"summary":"a\u001b[2Jb","method":"m"}`},
		"turned text":        {"write_report_draft", `{"summary":"a\u202eb","method":"m"}`},
		"far too long":       {"write_report_draft", `{"summary":"` + strings.Repeat("a", casefile.MostReport+1) + `","method":"m"}`},
	} {
		o.model.does(call[0], call[1])
		if _, err := o.DraftReport(ctx); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	// More fields than it may fill change nothing.
	o.model.does("write_report_draft", good+`,"title":"Its title","who":"operator","version":1,"number":1,"finding":"F-002","state":"confirmed","paths":[{"text":"x"}]}`)
	if n, err := o.DraftReport(ctx); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	list, err := o.Case().Reports(ctx)
	if err != nil || len(list) != 2 || list[0].Who != "agent" || !reflect.DeepEqual(list[0].Text, casefile.ReportText{Summary: "Its words", Method: "m"}) {
		t.Fatalf("%+v, %v", list, err)
	}
	if list[1].Who != "operator" || !reflect.DeepEqual(list[1].Text, mine) {
		t.Errorf("the version of a person changed: %+v", list[1])
	}
	if now, _, there, err := o.Case().ReportDraft(ctx); err != nil || !there || !reflect.DeepEqual(now, later) {
		t.Errorf("what a person is writing changed: %+v, %v", now, err)
	}
	if after, err := o.Case().Findings(ctx); err != nil || !reflect.DeepEqual(before, after) {
		t.Errorf("a finding changed: %+v, %v", after, err)
	}
	if got := o.ran(); len(got) != 0 {
		t.Errorf("it ran %q", got)
	}
}

func TestNoDraftInAutonomous(t *testing.T) {
	o := newOffice(t)
	o.evidence("x", &casefile.Facts{Services: []casefile.ServiceSeen{seen("10.0.0.5", 22, "OpenSSH")}})
	o.mode = action.Autonomous
	o.model.does("write_report_draft", `{"summary":"s","method":"m"}`)
	if _, err := o.DraftReport(t.Context()); err == nil || !strings.Contains(err.Error(), "only what its brief says") {
		t.Error(err)
	}
	if list, _ := o.Case().Reports(t.Context()); len(list) != 0 || len(o.model.sent()) != 0 {
		t.Error("it wrote something, or asked the AI")
	}
	// Without a brief the tool is not there either, whatever the model calls.
	r := &run{a: o.Agent, phase: talks, mode: action.Autonomous}
	if slices.ContainsFunc(r.tools(), func(x tool) bool { return x.Name == "write_report_draft" }) {
		t.Error("the tool is offered in a chat")
	}
}
