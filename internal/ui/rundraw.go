package ui

import (
	"slices"

	"github.com/xkaper001/rogue/internal/app"
)

func (r *runMenu) draw(m *Model, w int) []string {
	f := r.frame(m.h)
	out := r.drawTop(m.look, w, f)
	out = append(out, block(r.drawBody(m, w, f.body), w, f.body)...)
	return append(out, m.look.rule(w), m.look.hints(w, r.keys(), []hint{{"esc", "close"}}))
}

// drawCheck shows the command and everything Rogue knows about it. If it does not
// fit, it scrolls, and Enter shows the rest before it runs anything.
func (r *runMenu) drawCheck(m *Model, c app.Check, w, room int) []string {
	l := m.look
	out := append(wrapCommand(c.Command, w, l.bold), "")
	spare := 0 // for a short command, so that what is below it stays in its place
	if c.Call != nil {
		out = append(callRows(l, *c.Call, w, 14), "")
	} else if len(out) < 3 {
		out, spare = append(out, ""), 1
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
	if c.Answer != app.Refused {
		for _, s := range c.Reasons {
			add(wrap("! "+sentence(s), w, l.attention)...)
		}
	}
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
	r.drawn = r.check
	if spare > 0 && len(out) > room {
		out = slices.Delete(out, 1, 2)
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
