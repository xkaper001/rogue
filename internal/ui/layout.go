package ui

// The sizes from docs/07-interface.md.
const (
	minWidth, minHeight = 60, 20
	twoPanes            = 80
	threePanes          = 110
)

// Rect is a part of the window, in cells.
type Rect struct{ X, Y, W, H int }

// Layout says where each part of a workspace screen goes. A part that is not
// shown has no width.
type Layout struct {
	TooSmall             bool
	Header, Footer       Rect
	Left, Centre, Right  Rect
	OnePane, RightIsOver bool
}

// layOut splits the window. The header and the footer each have a line under or
// over them.
func layOut(w, h int, right bool) Layout {
	if w < minWidth || h < minHeight {
		return Layout{TooSmall: true}
	}
	l := Layout{Header: Rect{0, 0, w, 2}, Footer: Rect{0, h - 2, w, 2}}
	body := Rect{0, 2, w, h - 4}
	l.Left, l.Centre = body, body
	switch {
	case w < twoPanes:
		l.OnePane = true
	case w < threePanes:
		l.Left.W = 22
	default:
		l.Left.W = 30
	}
	if !l.OnePane {
		l.Centre.X, l.Centre.W = l.Left.W+1, w-l.Left.W-1 // a line stands between them
	}
	if !right {
		return l
	}
	l.Right = body
	if w >= threePanes {
		l.Right.W = max(38, w/4)
		l.Centre.W -= l.Right.W + 1
	} else {
		l.RightIsOver = true
		if l.Right.W = 50; l.OnePane {
			l.Right.W = w
		}
	}
	l.Right.X = w - l.Right.W
	return l
}

// middle places a box in the window, a little above the centre.
func middle(w, h, boxW, boxH int) Rect {
	boxW, boxH = min(boxW, w), min(boxH, h)
	return Rect{(w - boxW) / 2, max(0, (h-boxH)*2/5), boxW, boxH}
}

// window returns which rows of a list to show, so that the chosen one is
// visible. It moves the list no more than it has to.
func window(top, chosen, count, height int) int {
	if chosen < top {
		top = chosen
	}
	if chosen >= top+height {
		top = chosen - height + 1
	}
	return max(0, min(top, count-height))
}
