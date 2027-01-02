package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func finderOf(chosen string, names ...string) *finder {
	var items []option
	for _, n := range names {
		name, also, _ := strings.Cut(n, "|")
		items = append(items, option{value: name, label: name, also: also})
	}
	l := newLook(Themes[0])
	return newFinder(items, option{label: "Other"}, chosen, newField(l, "", ""))
}

func (s *finder) found(text string) string {
	s.field.set(text)
	s.search()
	var out []string
	for _, i := range s.hits {
		out = append(out, s.items[i].label)
	}
	return strings.Join(out, " ")
}

func TestFinding(t *testing.T) {
	s := finderOf("", "a/gpt-5", "b/large-gpt", "c/xgpt-mini", "gpt", "maker/Sonnet-4.5|Claude: Nice Name", "ünit/ÄB-1", "z/large-x-mini")
	for typed, want := range map[string]string{
		"":             "a/gpt-5 b/large-gpt c/xgpt-mini gpt maker/Sonnet-4.5 ünit/ÄB-1 z/large-x-mini",
		"gpt":          "gpt a/gpt-5 b/large-gpt c/xgpt-mini", // the exact one, then the start of a part, then the rest
		" GPT  ":       "gpt a/gpt-5 b/large-gpt c/xgpt-mini",
		"mini large":   "z/large-x-mini",
		"large mini":   "z/large-x-mini",
		"name sonnet":  "maker/Sonnet-4.5",
		"NICE":         "maker/Sonnet-4.5",
		"4.5":          "maker/Sonnet-4.5",
		"äb":           "ünit/ÄB-1",
		"nit":          "ünit/ÄB-1",
		"/":            "a/gpt-5 b/large-gpt c/xgpt-mini maker/Sonnet-4.5 ünit/ÄB-1 z/large-x-mini",
		"gpt nonsense": "",
		"?":            "",
	} {
		if got := s.found(typed); got != want {
			t.Errorf("%q: %q, not %q", typed, got, want)
		}
	}
	if s.found("nonsense"); s.chosen().label != "Other" {
		t.Errorf("%+v", s.chosen())
	}
	if s = finderOf("c", "a", "b", "c"); s.chosen().label != "c" {
		t.Error("the one from before is not chosen")
	}
	if s = finderOf("gone", "a", "b"); s.chosen().label != "Other" {
		t.Error("another one is chosen in place of one that is not in the list")
	}
}

// It says 2 seconds for what takes some milliseconds, so that a busy computer
// does not fail it.
func TestFindingIsQuick(t *testing.T) {
	var names []string
	for i := range 2000 {
		names = append(names, fmt.Sprintf("maker-%d/some-model-%d-instruct|Some Model %d", i%50, i, i))
	}
	s, l := finderOf("", names...), newLook(Themes[0])
	began := time.Now()
	for _, r := range "instruct 19 model so" {
		s.key(&Model{look: l}, tea.KeyPressMsg{Code: r, Text: string(r)})
		s.draw(l, 76, 30)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("20 letters took %v", took)
	}
	if len(s.hits) == 0 || slices.Contains(s.hits, 0) {
		t.Errorf("%d found", len(s.hits))
	}
}

func BenchmarkFinding(b *testing.B) {
	var names []string
	for i := range 2000 {
		names = append(names, fmt.Sprintf("maker-%d/some-model-%d-instruct|Some Model %d", i%50, i, i))
	}
	s, l := finderOf("", names...), newLook(Themes[0])
	s.field.set("some 19")
	for b.Loop() {
		s.search()
		s.draw(l, 76, 30)
	}
}
