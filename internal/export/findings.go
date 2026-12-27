package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Finding is one row of the findings.
type Finding struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	Status    string   `json:"status"`
	Where     string   `json:"where,omitempty"`
	Summary   string   `json:"summary"`
	Uncertain string   `json:"uncertain,omitempty"`
	Fix       string   `json:"fix,omitempty"`
	Evidence  []string `json:"evidence"`
}

// Findings are the ones that a person confirmed, and what comes with them.
type Findings struct {
	Made    string    `json:"made"`
	Log     string    `json:"log"` // the latest hash, or that it was changed
	List    []Finding `json:"findings"`
	LeftOut []string  `json:"left_out"` // the IDs of those that nobody confirmed
}

// CSV writes the findings as a table. The last rows say what was left out, and
// the latest hash of the log.
func (f Findings) CSV() ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	row := func(cells ...string) error {
		for i := range cells {
			cells[i] = cell(cells[i])
		}
		return w.Write(cells)
	}
	err := row("Finding", "What we found", "Severity", "Status", "Where", "What it means", "Not sure", "What to do", "Evidence")
	for _, x := range f.List {
		if err == nil {
			err = row(x.ID, x.Title, x.Severity, x.Status, x.Where, x.Summary, x.Uncertain, x.Fix, strings.Join(x.Evidence, " "))
		}
	}
	for _, x := range [][2]string{{"Left out", strings.Join(f.LeftOut, " ")}, {"Log", f.Log}} {
		if err == nil {
			err = row(x[0], x[1], "", "", "", "", "", "", "")
		}
	}
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	return b.Bytes(), err
}

// cell keeps a spreadsheet from reading text as a formula, also when something
// that spreadsheets skip comes first.
func cell(s string) string {
	first := strings.TrimLeft(s, " \"'`\u00a0\u3000\ufeff\n")
	if first != "" && strings.ContainsRune("=+-@\t\r|%＝＋－＠", []rune(first)[0]) {
		s = "'" + s
	}
	return Visible(s)
}

// JSON writes the findings for a program. Hidden characters are written as
// \u001b, which a program reads as what they are.
func (f Findings) JSON() ([]byte, error) { return plainJSON(f) }

func plainJSON(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return append(VisibleJSON(b), '\n'), err
}

// VisibleJSON writes hidden characters in JSON as \u001b. It stays the same JSON.
func VisibleJSON(b []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(b) {
		switch {
		case r == '\n' || !Hidden(r):
			out.WriteRune(r)
		case r > 0xffff:
			a, b := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, a, b)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}
