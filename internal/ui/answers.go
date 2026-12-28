package ui

import (
	"strings"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// answers is a question with fixed answers. The list of huh holds what is
// chosen, checks it and scrolls. Rogue draws the lines, so that they look like
// every other list and all text in them is escaped.
type answers struct {
	list *huh.Select[int]
	at   *int
	last int // the number of the last answer
}

// newAnswers makes a list whose chosen line is always in at.
func newAnswers(items []option, at *int) *answers {
	bind := func(keys ...string) key.Binding { return key.NewBinding(key.WithKeys(keys...)) }
	// Only these keys do anything. h, l and tab are for other things here, and
	// there is no filter to type in.
	keys := &huh.KeyMap{Select: huh.SelectKeyMap{Up: bind("up", "k"), Down: bind("down", "j"), GotoTop: bind("home"), GotoBottom: bind("end"), Submit: bind("enter")}}
	plain := huh.ThemeFunc(func(bool) *huh.Styles { return &huh.Styles{} })
	c := &answers{list: huh.NewSelect[int]().Value(at), at: at}
	c.fill(items, func(i int) string { return items[i].label })
	c.list.WithTheme(plain).WithKeyMap(keys)
	c.list.Focus()
	return c
}

// fill sets the lines. The chosen one stays chosen.
func (c *answers) fill(items []option, line func(int) string) {
	c.last = len(items) - 1
	all := make([]huh.Option[int], len(items))
	for i := range items {
		all[i] = huh.NewOption(line(i), i)
	}
	c.list.Options(all...)
}

// key moves, or on enter reports whether the answer passed the check.
func (c *answers) key(k tea.KeyPressMsg, check func(int) error) (done bool, err error) {
	switch s := k.String(); {
	case (s == "up" || s == "k") && *c.at == 0, (s == "down" || s == "j") && *c.at == c.last:
		return false, nil // huh would go round to the other end
	case s == "pgup" || s == "pgdown": // huh counts lines here, not answers
		*c.at, _ = move(k, *c.at, c.last+1)
		return false, nil
	}
	c.list.Validate(check).Update(k)
	if at, ok := c.list.Hovered(); ok {
		*c.at = at
	}
	err = c.list.Error()
	return k.String() == "enter" && err == nil, err
}

// draw shows as many answers as fit in room.
func (c *answers) draw(l look, items []option, w, room int) []string {
	x := layList(items, room)
	high := 0
	c.fill(items, func(i int) string {
		rows := x.item(l, items[i], w, i == *c.at, nil)
		if x.gap == 1 && i < c.last {
			rows = append(rows, "")
		}
		if i < x.show {
			high += len(rows)
		}
		return strings.Join(rows, "\n")
	})
	c.list.WithHeight(high).WithWidth(w)
	return x.count(l, *c.at, len(items), strings.Split(c.list.View(), "\n"))
}
