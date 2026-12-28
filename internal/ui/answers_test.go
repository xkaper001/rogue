package ui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func sampleAnswers(n int, help bool) (out []option) {
	for i := range n {
		o := option{value: itoa(i), label: "Answer " + itoa(i), right: strings.Repeat("r", i%5)}
		if help {
			o.help = "What happens then, in a line that is too long for a small window, " + itoa(i)
		}
		out = append(out, o)
	}
	return out
}

// The list of huh looks exactly like the other lists, colours included.
func TestAnswersLookLikeEveryList(t *testing.T) {
	l := rose
	hostile := []option{{label: "a\x1b[31mred\x1b[0m\nb", help: "\x1b]8;;http://x\x07link\x1b]8;;\x07 \x9b2J", right: "\r\t\u202e"}, {label: "日本語のとても長い名前 " + strings.Repeat("界", 60), help: "👩‍💻 🇩🇪"}, {label: "", help: ""}}
	for _, items := range [][]option{sampleAnswers(1, true), sampleAnswers(3, true), sampleAnswers(4, false), sampleAnswers(9, true), sampleAnswers(30, false), hostile} {
		for _, w := range []int{20, 56, 76} {
			for _, room := range []int{1, 2, 4, 7, 12, 40} {
				at, f := 0, &form{}
				a := newAnswers(items, &at)
				for _, k := range []string{"", "down", "j", "up", "pgdown", "end", "down", "k", "home", "up", "pgdown", "pgup"} {
					if k != "" {
						key := named[k]
						if key.Code == 0 {
							key = tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
						}
						want, _ := move(key, f.sel, len(items))
						if f.sel = want; k == "home" {
							f.sel = 0
						}
						if done, err := a.key(key, func(int) error { return errors.New("only enter checks") }); done || err != nil {
							t.Fatal(k, done, err)
						}
					}
					got, want := a.draw(l, items, w, room), f.rows(l, items, w, room, true, nil)
					if at != f.sel {
						t.Fatalf("%s: at %d, not %d", k, at, f.sel)
					}
					if g, w := strings.Join(block(got, w, len(want)), "\n"), strings.Join(block(want, w, len(want)), "\n"); len(got) != len(want) || g != w {
						t.Fatalf("%d answers, room %d, after %q:\n%q\n%q", len(items), room, k, g, w)
					}
				}
			}
		}
	}
}

func TestOnlyEnterAnswers(t *testing.T) {
	items, at := sampleAnswers(3, true), 1
	a := newAnswers(items, &at)
	no := errors.New("not possible yet")
	for _, k := range []tea.KeyPressMsg{named["tab"], named["shift+tab"], named["left"], named["right"], named["space"], named["esc"], {Code: 'h', Text: "h"}, {Code: 'l', Text: "l"}, {Code: '/', Text: "/"}, {Code: 'g', Text: "g"}, {Code: 'h', Mod: tea.ModCtrl}, {Code: 'm', Mod: tea.ModCtrl}, {Code: 'i', Mod: tea.ModCtrl}} {
		if done, err := a.key(k, func(int) error { return nil }); done || err != nil || at != 1 {
			t.Errorf("%s: %v, %v, at %d", k, done, err, at)
		}
	}
	if done, err := a.key(named["enter"], func(i int) error {
		if i != 1 {
			t.Error("it checks answer", i)
		}
		return no
	}); done || err != no {
		t.Error(done, err)
	}
	if done, err := a.key(named["enter"], func(int) error { return nil }); !done || err != nil {
		t.Error(done, err)
	}
}
