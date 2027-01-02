package ui

import (
	"github.com/xkaper001/rogue/internal/app"
)

// drawDetails is the right side: what changed for a scan, and all the words of
// anything else.
func (t *timeline) drawDetails(m *Model, list []app.Event, w, h int) []string {
	if len(list) == 0 {
		return nil
	}
	l, now := m.look, m.opts.Now()
	e := list[t.at(list)]
	var out []string
	compared := t.data.Compare(e.Evidence, t.with)
	if len(compared) > 0 {
		out = t.drawChanges(m, e, compared, w)
	} else {
		out = append([]string{""}, wrap(sentence(e.Kind), w, l.bold)...)
		out = append(out, wrap(e.Text, w, l.plain)...)
		out = append(out, "", l.fact(w, "When", span{dayAndTime(e.At, now), l.plain}), l.fact(w, "By", span{e.By, l.plain}))
		if e.Ref != "" {
			out = append(out, l.fact(w, "Saved as", span{e.Ref, l.plain}))
		}
		if e.Kind == app.ScanEvent && e.Evidence != 0 {
			out = append(append(out, ""), wrap("There is no earlier scan of the same host to compare with.", w, l.dim)...)
		}
	}
	keys := []hint{{"enter", "open " + map[bool]string{true: "scan", false: "it"}[e.Kind == app.ScanEvent]}}
	if len(compared) > 0 {
		keys = append(keys, hint{"v", "compare another"})
	}
	room := max(1, h-2)
	t.scroll = max(0, min(t.scroll, len(out)-room))
	more := len(out) - t.scroll - room
	out = block(out[t.scroll:], w, room)
	if more > 0 {
		out[room-1] = l.dim.Render("↓ " + itoa(more) + " more, pgdn")
	}
	return append(out, l.rule(w), l.hints(w, keys, nil))
}

func (t *timeline) drawChanges(m *Model, e app.Event, compared []app.Comparison, w int) []string {
	l, now := m.look, m.opts.Now()
	out := append([]string{"", l.label("What changed")}, wrap(e.Text, w, l.dim)...)
	for i, c := range compared {
		if i > 0 {
			out = append(out, l.rule(w))
		}
		if len(compared) > 1 {
			out = append(out, "", paint(w, nil, span{c.Host, l.bold}))
		}
		ref := func(label string, s app.ScanRef) string {
			return paint(w, nil, span{label + " ", l.dim}, span{s.ID, l.ref}, span{spaces(13-cellWidth(label+s.ID)) + dayAndTime(s.At, now), l.plain})
		}
		out = append(out, "", ref("before", c.Before), ref("after", c.After))
		if c.After.Partial {
			out = append(out, wrap("! This scan was cut off, so it saw less than it was asked to.", w, l.attention)...)
		}
		if c.Before.Partial {
			out = append(out, wrap("! The earlier scan was cut off, so something may only look new.", w, l.attention)...)
		}
		out = append(out, l.changes(c, w)...)
	}
	return out
}

// changes lists the ports of a comparison in groups.
func (l look) changes(c app.Comparison, w int) []string {
	var out []string
	text := func(s string, st span) {
		for _, r := range wrap(s, w-3, st.style) {
			out = append(out, "   "+r)
		}
	}
	for _, g := range []struct {
		what, title string
		mark        span
	}{
		{app.NewPort, "New", span{"+  ", l.good}},
		{app.DifferentPort, "Different", span{"~  ", l.attention}},
		{app.MissingPort, "Not seen this time", span{"–  ", l.attention}},
		{app.BlockedPort, "Not tested this time", span{"!  ", l.attention}},
		{app.SamePort, "The same", span{"=  ", l.dim}},
	} {
		n := 0
		for _, p := range c.Ports {
			if p.What != g.what {
				continue
			}
			if n++; n == 1 {
				out = append(out, l.rule(w), l.label(g.title))
			}
			out = append(out, paint(w, nil, g.mark, span{p.Port + " ", l.plain}, span{p.Is, l.plain}))
			if p.Was != "" {
				text("was "+p.Was, span{"", l.dim})
			}
		}
		switch {
		case n == 0:
		case g.what == app.MissingPort:
			text(app.WhyMissing, span{"", l.dim})
		case g.what == app.BlockedPort:
			text(app.WhyBlocked, span{"", l.dim})
		case g.what == app.SamePort:
			text("same versions as before", span{"", l.dim})
		}
	}
	if len(c.Ports) == 0 {
		out = append(out, l.rule(w), l.dim.Render("Neither scan saw an open port."))
	}
	return out
}
