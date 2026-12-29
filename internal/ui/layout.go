package ui

// The sizes from docs/07-interface.md.
const (
	minWidth, minHeight = 60, 20
	twoPanes            = 80
	threePanes          = 110
)

// What each pane keeps at least, whatever somebody wishes.
const (
	leastLeft, leastCentre, leastRight = 18, 40, 30
	leastBelow                         = 20 // of what the agent's pane lies over
)

// sizes are the widths somebody wished for. 0 means the usual width.
type widths struct {
	left, right int // of the main screen
	list        int // beside the text of evidence
}

// Rect is a part of the window, in cells.
type Rect struct{ X, Y, W, H int }

// Layout says where each part of a workspace screen goes. A part that is not
// shown has no width.
type Layout struct {
	TooSmall             bool
	Header, Footer       Rect
	Left, Centre, Right  Rect
	OnePane, RightIsOver bool
	MostLeft, MostRight  int // how wide these can be made now
}

// layOut splits the window with the usual widths.
func layOut(w, h int, right bool) Layout { return widths{}.layOut(w, h, right) }

// layOut splits the window. The header and the footer each have a line under or
// over them. A wish that does not fit is squeezed, the left one last, and counts
// again once there is room.
func (s widths) layOut(w, h int, right bool) Layout {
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
		if l.MostLeft = w - 1 - leastCentre; right && w >= threePanes {
			l.MostLeft -= 1 + leastRight
		}
		l.Left.W = wished(s.left, l.Left.W, leastLeft, l.MostLeft)
		l.Centre.X, l.Centre.W = l.Left.W+1, w-l.Left.W-1 // a line stands between them
	}
	if !right {
		return l
	}
	l.Right = body
	if w >= threePanes {
		l.MostRight = l.Centre.W - 1 - leastCentre
		l.Right.W = wished(s.right, max(38, w/4), leastRight, l.MostRight)
		l.Centre.W -= l.Right.W + 1
	} else if l.RightIsOver = true; !l.OnePane {
		l.MostRight = w - 1 - leastBelow
		l.Right.W = wished(s.right, 50, leastRight, l.MostRight)
	}
	l.Right.X = w - l.Right.W
	return l
}

// listWidth is how wide the list beside a text is, and how wide it can be.
func (s widths) listWidth(w int) (now, most int) {
	most = w - 1 - leastCentre
	return wished(s.list, 37, leastLeft, most), most
}

// wished is a width as somebody wants it, or the usual one, as far as it fits.
func wished(want, usual, least, most int) int {
	if want == 0 {
		want = usual
	}
	return max(least, min(want, most))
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
