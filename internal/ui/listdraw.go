package ui

import "slices"

// listLayout is how a list is drawn: with help under each line if there is room
// for it, and a line between them if there is room for that too.
type listLayout struct {
	lines, gap, show int
	even             bool // each takes as many lines, because the list scrolls
}

func layList(items []option, room int) listLayout {
	lines, gap := 1, 0
	if slices.ContainsFunc(items, func(o option) bool { return o.help != "" }) {
		lines = 2
	}
	if len(items)*(lines+1) <= room && lines == 2 {
		gap = 1
	}
	if len(items)*lines > room && lines == 2 && len(items) > 4 {
		lines = 1
	}
	show := max(1, room/(lines+gap))
	return listLayout{lines, gap, show, len(items) > show}
}

// item draws one of them. marked is nil where only one can be chosen.
func (x listLayout) item(l look, o option, w int, on bool, marked *bool) []string {
	name := l.plain
	if x.lines == 2 { // it stands out from the help under it
		name = l.bold
	}
	left, indent := []span{{o.label, name}}, ""
	if marked != nil {
		box := span{"[ ] ", l.dim}
		if *marked {
			box = span{"[x] ", l.good}
		}
		left, indent = append([]span{box}, left...), "    "
	}
	out := []string{l.row(w, on, left, []span{{o.right, l.dim}})}
	if x.lines == 2 && o.help != "" {
		// The second line has no mark.
		out = append(out, l.under(w, on, indent+o.help))
	} else if x.lines == 2 && x.even {
		out = append(out, "")
	}
	return out
}

// count says where the list is, if not all of it is shown.
func (x listLayout) count(l look, at, all int, out []string) []string {
	if all > x.show {
		out = append(out, l.dim.Render(" "+itoa(at+1)+" of "+itoa(all)))
	}
	return out
}

// rows draws a list that huh has no field for.
func (f *form) rows(l look, items []option, w, room int, active bool, marked func(int) bool) []string {
	x := layList(items, room)
	f.top = window(f.top, f.sel, len(items), x.show)
	var out []string
	for i := f.top; i < min(len(items), f.top+x.show); i++ {
		var mark *bool
		if marked != nil {
			on := marked(i)
			mark = &on
		}
		out = append(out, x.item(l, items[i], w, active && i == f.sel, mark)...)
		if x.gap == 1 && i+1 < len(items) {
			out = append(out, "")
		}
	}
	return x.count(l, f.sel, len(items), out)
}
