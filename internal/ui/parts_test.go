package ui

import (
	"os"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

var rose = newLook(Themes[0])

func TestLayoutFillsTheWindow(t *testing.T) {
	for w := 40; w <= 200; w++ {
		for _, h := range []int{10, 20, 24, 45} {
			for _, right := range []bool{false, true} {
				l := layOut(w, h, right)
				if small := w < 60 || h < 20; l.TooSmall != small {
					t.Fatalf("%dx%d: too small %v", w, h, l.TooSmall)
				} else if small {
					continue
				}
				if l.Header.H+l.Centre.H+l.Footer.H != h || l.Footer.Y != h-2 {
					t.Fatalf("%dx%d: %+v", w, h, l)
				}
				sum := l.Centre.W
				if !l.OnePane {
					sum += l.Left.W + 1
				}
				if right && !l.RightIsOver {
					sum += l.Right.W + 1
				}
				if sum != w || l.OnePane != (w < 80) || right && l.RightIsOver != (w < 110) {
					t.Fatalf("%dx%d right %v: %+v", w, h, right, l)
				}
				if right && l.Right.X+l.Right.W != w || l.Centre.W < 40 {
					t.Fatalf("%dx%d right %v: %+v", w, h, right, l)
				}
			}
		}
	}
}

func TestWindowKeepsTheChosenRowVisible(t *testing.T) {
	top := 0
	for _, step := range []struct{ chosen, want int }{{0, 0}, {4, 0}, {5, 1}, {9, 5}, {5, 5}, {4, 4}, {0, 0}} {
		if top = window(top, step.chosen, 10, 5); top != step.want {
			t.Errorf("chosen %d: top %d, want %d", step.chosen, top, step.want)
		}
	}
	if window(3, 1, 2, 5) != 0 {
		t.Error("a short list does not scroll")
	}
}

func TestLinesHaveTheExactWidth(t *testing.T) {
	long := strings.Repeat("wide 日本語 text ", 20)
	for w := 1; w < 120; w++ {
		for _, texts := range [][]span{nil, {{"a", rose.plain}}, {{long, rose.plain}}, {{"one", rose.bold}, {long, rose.dim}, {"x", rose.dim}}} {
			for name, got := range map[string]string{
				"paint": paint(w, nil, texts...), "ends": ends(w, nil, texts, []span{{"right", rose.dim}}),
				"row": rose.row(w, true, texts, []span{{"3", rose.dim}}),
			} {
				if n := cellWidth(got); n != w {
					t.Fatalf("%s at %d is %d wide: %q", name, w, n, unstyled(got))
				}
			}
		}
	}
	if got := unstyled(paint(8, nil, span{"abcdefghij", rose.plain})); got != "abcdefg…" {
		t.Errorf("%q", got)
	}
	if got := unstyled(paint(3, nil, span{"abc", rose.plain})); got != "abc" {
		t.Errorf("%q", got)
	}
	if got := unstyled(rose.row(20, true, []span{{"10.0.0.5", rose.plain}}, []span{{"3", rose.dim}})); got != " › 10.0.0.5       3 " {
		t.Errorf("%q", got)
	}
	if got := unstyled(paint(20, nil, cells(20, []column{{8}, {0}, {5}}, span{"22/tcp", rose.plain}, span{"OpenSSH 8.2p1", rose.plain}, span{"open", rose.dim})...)); got != "22/tcp  OpenS… open " {
		t.Errorf("%q", got)
	}
}

func TestTargetTextCannotChangeTheScreen(t *testing.T) {
	bad := "a\x1b[2J\x1b]0;x\x07\u202eb\nc"
	for name, got := range map[string]string{
		"paint": paint(80, nil, span{bad, rose.plain}),
		"cells": paint(80, nil, cells(80, []column{{0}}, span{bad, rose.plain})...),
		"wrap":  strings.Join(wrap(bad, 80, rose.plain), "|"),
	} {
		got = unstyled(got)
		if strings.ContainsAny(got, "\x1b\x07\u202e\n") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestHintsLeaveOutWhatDoesNotFit(t *testing.T) {
	left := []hint{{"r", "run"}, {"f", "new finding"}, {"tab", "next pane"}}
	right := []hint{{"^K", "search"}, {"?", "explain"}}
	if got := unstyled(rose.hints(70, left, right)); got != "r run   f new finding   tab next pane            ^K search   ? explain" {
		t.Errorf("%q", got)
	}
	if got := unstyled(rose.hints(34, left, right)); got != "r run        ^K search   ? explain" {
		t.Errorf("%q", got)
	}
	if got := unstyled(rose.hints(20, left, right)); got != "r run      ? explain" {
		t.Errorf("%q", got)
	}
}

func TestPopupKeepsTheSize(t *testing.T) {
	base := strings.Join(block(nil, 80, 24), "\n")
	got := rose.popup(base, 80, 24, 60, []string{"hello", strings.Repeat("x", 100)})
	if lipgloss.Width(got) != 80 || lipgloss.Height(got) != 24 || !strings.Contains(unstyled(got), "│  hello ") {
		t.Errorf("%d×%d\n%s", lipgloss.Width(got), lipgloss.Height(got), unstyled(got))
	}
	if got := rose.popup(base, 80, 24, 60, make([]string, 100)); lipgloss.Height(got) != 24 {
		t.Error("a long popup must not grow the screen")
	}
}

// The brand is settled, so it must match the docs cell for cell.
func TestBrandMatchesTheDocs(t *testing.T) {
	b, err := os.ReadFile("../../docs/07-interface.md")
	if err != nil {
		t.Fatal(err)
	}
	docs := string(b)
	for name, art := range map[string]string{"emblem": emblem, "mask": emblemMask, "wordmark": wordmark} {
		if !strings.Contains(docs, "```text\n"+art+"\n```") {
			t.Errorf("the %s differs from the docs", name)
		}
	}
	for y, row := range strings.Split(emblem, "\n") {
		if n := len([]rune(row)); n != 20 || cellWidth(row) != 20 {
			t.Errorf("row %d is %d wide", y, n)
		}
	}
	for _, th := range Themes {
		if !strings.Contains(docs, "`"+th.Primary+"` | `"+th.Bright+"` | `"+th.Soft+"` | `"+th.Deep+"` | `"+th.OnTop+"`") {
			t.Errorf("the colours of %s differ from the docs", th.Name)
		}
	}
}
