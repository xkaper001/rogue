package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

func TestFormulasStayOutOfCells(t *testing.T) {
	for _, s := range []string{"=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", "  =1", `"=1"`, ` " +1`, "'=1", "\n=1", "\u00a0=1", "\ufeff=1", "＝1", "%0A=1", "|x"} {
		if got := cell(s); !strings.HasPrefix(got, "'") {
			t.Errorf("%q becomes %q", s, got)
		}
	}
	for _, s := range []string{"", "F-001", "10.0.0.5:80/tcp", "a = b", "medium"} {
		if got := cell(s); got != s {
			t.Errorf("%q becomes %q", s, got)
		}
	}
	for _, s := range hostile {
		b, err := Findings{Log: s, List: []Finding{{ID: "F-001", Title: s, Summary: s, Where: s, Evidence: []string{s}}}, LeftOut: []string{"F-002"}}.CSV()
		if err != nil {
			t.Fatal(err)
		}
		noControl(t, "the table", b)
		rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
		if err != nil || len(rows) != 4 {
			t.Errorf("%q: %d rows, %v", s, len(rows), err)
		}
	}
}

func TestJSON(t *testing.T) {
	for _, s := range append(hostile, "\U000e0001 tag") {
		b, err := Findings{List: []Finding{{ID: "F-001", Title: s}}}.JSON()
		if err != nil {
			t.Fatal(err)
		}
		noControl(t, "the JSON", b)
		var back Findings
		if err := json.Unmarshal(b, &back); err != nil || back.List[0].Title != strings.ToValidUTF8(s, "\ufffd") && s != "\xff\xfe" {
			t.Errorf("%q comes back as %q, %v", s, back.List, err)
		}
	}
}
