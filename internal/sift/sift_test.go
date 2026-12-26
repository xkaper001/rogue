package sift

import (
	"fmt"
	"strings"
	"testing"
)

func TestShorten(t *testing.T) {
	if got, cut := Shorten("a\nb\n", 100, "E-001"); cut || got != "a\nb\n" {
		t.Errorf("%q %v", got, cut)
	}
	var b strings.Builder
	for i := range 5000 {
		switch i {
		case 2500:
			b.WriteString("ERROR: the server went away\n")
		case 2600:
			b.WriteString("[critical] made-up issue CVE-2026-0001\n")
		default:
			fmt.Fprintf(&b, "line %d\n", i)
		}
	}
	got, cut := Shorten(b.String(), 4000, "E-007")
	for _, want := range []string{"line 0\n", "line 4999\n", "ERROR: the server", "[critical]", "lines left out]", "The full text is E-007"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if !cut || len(got) > 4200 {
		t.Errorf("%d bytes", len(got))
	}
	got, cut = Shorten(strings.Repeat("x", 100000), 2000, "E-008")
	if !cut || len(got) > 2000 || !strings.Contains(got, "more characters") {
		t.Errorf("%d bytes: %.100s", len(got), got)
	}
	got, _ = Shorten("start\n"+strings.Repeat("\r50% done", 1000)+"\rfinished\nend\n", 500, "E-009")
	if !strings.Contains(got, "finished\nend") || strings.Contains(got, "50%") {
		t.Errorf("%q", got)
	}
	if got, _ := Shorten(strings.Repeat("error error error\n", 10000), 1500, "E-010"); len(got) > 1700 {
		t.Errorf("%d bytes", len(got))
	}
}
