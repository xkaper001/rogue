package ui

import (
	"slices"

	"github.com/xkaper001/rogue/internal/app"
)

func (r *runMenu) draw(m *Model, w int) []string {
	l := m.look
	out := []string{ends(w, nil, []span{{r.title, l.bold}}, []span{{r.about, l.dim}}), ""}
	if r.own != nil {
		out = append(out, r.own.box(l, w, true)...)
	} else if r.call == 0 {
		room := max(3, m.h-24)
		if m.h < 26 {
			room = 1
		}
		first := window(0, r.at, len(r.actions), room)
		for i := first; i < min(len(r.actions), first+room); i++ {
			a := r.actions[i]
			st := l.plain
			if a.Unavailable != "" {
				st = l.dim
			}
			out = append(out, l.row(w, i == r.at, []span{{a.Title, st}}, []span{{a.Risk, l.dim}}))
			if i == r.at && room > 1 {
				out = append(out, l.under(w, true, a.Help))
			}
		}
		if len(r.actions) > room {
			out = append(out, l.dim.Render("   "+itoa(r.at+1)+" of "+itoa(len(r.actions))))
		}
	}
	if r.call == 0 {
		out = append(out, l.rule(w))
	}
	left := []hint{{"enter", "run"}, {"e", "edit command"}, {"o", "options"}, {"↑↓", "choose"}}
	if r.own != nil {
		left = []hint{{"enter", "run"}}
		if r.check == nil {
			left[0].does = "check"
		}
	}
	if r.call != 0 {
		left = []hint{{"enter", "run"}}
	}
	a := r.actions[r.at]
	c := r.check
	switch {
	case a.Unavailable != "":
		out = append(out, wrap("Not available: "+a.Unavailable+".", w, l.attention)...)
		left = []hint{{"↑↓", "choose"}}
	case r.err != "":
		out = append(out, wrap(r.err, w, l.danger)...)
	case c == nil && a.Kind == app.OwnCommand:
		out = append(out, wrap("Rogue shows what your command reaches before anything runs.", w, l.dim)...)
		if r.own == nil {
			left = []hint{{"enter", "write it"}, {"↑↓", "choose"}}
		}
	case c == nil:
		out = append(out, l.dim.Render("Checking…"))
	default:
		out = append(out, r.drawCheck(m, *c, w, m.h-4-len(out)-3)...)
		scopeKey := "s"
		if r.own != nil {
			scopeKey = "^O"
		}
		switch {
		case c.Answer == app.Refused:
			left = append(left, hint{scopeKey, "open scope"})
			if c.Instead != nil {
				left[0].does = "show this instead"
			} else if !r.more {
				left = left[1:]
			}
		case c.Answer == app.TypeHost && len(c.Names) == 1:
			left = append(left, hint{scopeKey, "add to scope"})
		}
	}
	if r.more && r.check != nil {
		left = append([]hint{{"enter", "read on"}}, left[1:]...)
	}
	return append(out, l.rule(w), l.hints(w, left, []hint{{"esc", "close"}}))
}

// drawCheck shows the command and everything Rogue knows about it. If it does not
// fit, it scrolls, and Enter shows the rest before it runs anything.
func (r *runMenu) drawCheck(m *Model, c app.Check, w, room int) []string {
	l := m.look
	out := append(wrapCommand(c.Command, w, l.bold), "")
	if c.Call != nil {
		out = append(callRows(l, *c.Call, w, 14), "")
	}
	add := func(rows ...string) { out = append(out, rows...) }
	if c.Answer == app.Refused {
		add(wrap("Blocked: "+c.Reason+". Nothing was sent.", w, l.danger)...)
		if c.Instead != nil {
			add("", l.label("Run this instead"))
			add(wrapCommand(c.Safer, w, l.plain)...)
			add(l.dim.Render("The same scan without the excluded part"), "")
		} else {
			if !m.work.learns() {
				add(wrap("Exclusions apply to you as well as the agent.", w, l.dim)...)
			}
		}
		if outside := slices.ContainsFunc(c.Reaches, func(x app.Reach) bool { return !x.InScope }); outside && m.work.learns() {
			add(wrap("Why this matters: you may only test what somebody with the right to decide has allowed, and never what is excluded. Testing anything else can be a crime, even by mistake. Read the address again. If your permission does cover it, change your scope first.", w, l.plain)...)
		}
	} else {
		for _, s := range c.Reasons {
			add(wrap("! "+sentence(s), w, l.attention)...)
		}
	}
	for i, x := range c.Reaches {
		label, st := "", l.good
		if !x.InScope {
			st = l.attention
		}
		if i == 0 {
			label = "Reaches"
		}
		add(l.fact(w, label, span{x.Name + " ", l.plain}, span{reachSign(x) + " " + x.Verdict, st}))
	}
	if len(c.Reaches) == 0 {
		add(l.fact(w, "Reaches", span{"nothing that Rogue can see", l.attention}))
	}
	where, by := m.place(c)
	add(l.fact(w, where, by...))
	limit := "stopped after " + clock(c.Limit)
	if c.Estimate > 0 {
		limit = "about " + clock(c.Estimate) + ", " + limit
	}
	add(l.fact(w, "Time", span{limit, l.plain}))
	if host := m.work.ws.Host(); host.Remote && c.Call == nil {
		if _, most, forever := m.work.ws.Leaving(); !forever && c.Limit > most {
			add(wrap("Without Rogue it goes on for at most "+long(most)+". To stop it from another computer:", w, l.dim)...)
			add(wrapCommand(host.Stop, w, l.dim)...)
		}
	}
	if len(c.NotTested) > 0 {
		add(l.fact(w, "Not tested", span{few(c.NotTested), l.plain}))
	}
	for _, s := range c.Warnings {
		add(wrap(sentence(s), w, l.dim)...)
	}
	if r.more = false; len(out) <= room {
		r.scroll, r.page = 0, room
		return out
	}
	r.page = max(1, room-1)
	r.scroll = min(r.scroll, len(out)-r.page)
	r.more = r.scroll+r.page < len(out)
	lines := l.attention.Render("lines " + itoa(r.scroll+1) + "–" + itoa(r.scroll+r.page) + " of " + itoa(len(out)) + ", pgup and pgdn scroll")
	return append(slices.Clone(out[r.scroll:r.scroll+r.page]), lines)
}
