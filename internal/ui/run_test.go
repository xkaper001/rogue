package ui

import (
	"slices"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

// Nothing about a command may be hidden when Enter runs it.
func TestNothingRunsBeforeAllOfItWasShown(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.size(60, 20)
		d.press("ctrl+k")
		d.write("own com")
		d.press("enter", "y")
		words := make([]string, 0, 60)
		for i := range 60 {
			words = append(words, "http://10.0.0."+itoa(i+20)+"/")
		}
		d.write("curl " + strings.Join(words, " "))
		d.press("enter")
		seen := ""
		for i := 0; d.m.top() != nil; i++ {
			if i > 60 {
				t.Fatalf("it never ends:\n%s", d.text())
			}
			if len(d.world.Started()) > 0 {
				t.Fatal("it runs while the popup is open")
			}
			seen += d.text()
			d.press("enter")
		}
		if len(d.world.Started()) != 1 {
			t.Fatalf("%q", d.world.Started())
		}
		for _, w := range append(words, "not enforced", "stopped after") {
			if !strings.Contains(seen, w) {
				t.Errorf("%s was never shown", w)
			}
		}
	})
}

func TestWrapCommand(t *testing.T) {
	st := lipgloss.NewStyle()
	for command, want := range map[string][]string{
		"nmap --exclude 10.0.0.10 10.0.0.0/24": {"nmap ", "--exclude ", "10.0.0.10 ", "10.0.0.0/24"},
		"echo 0123456789abcdefgh":              {"echo ", "0123456789ab", "cdefgh"},
		"echo é":                               {"echo ", "<U+00E9>"},
		"a b":                                  {"a b"},
	} {
		got := wrapCommand(command, 12, st)
		for i := range got {
			got[i] = strings.TrimRight(got[i], " ")
			if i < len(want) {
				want[i] = strings.TrimRight(want[i], " ")
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: %q", command, got)
		}
	}
}
