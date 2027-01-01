package ui

import (
	"image/color"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// The pieces of the look from docs/07-interface.md: stamps, labels, tabs, arrows,
// bars and flat boxes. Only Rogue's own words go through caps and low. What comes
// from a target, a tool, a model or the operator keeps its spelling.

func caps(s string) string { return strings.ToUpper(s) }
func low(s string) string  { return strings.ToLower(s) }

// The signs of the look.
const (
	arrow    = "▸" // what to do now
	opens    = "↗" // a key opens this
	over     = "●" // a step that is done
	waiting  = "◆" // the step that runs or waits
	usedCell = "▓"
	restCell = "╱"
)

// sign is one of them, or what every font has where symbols are off.
func (l look) sign(s string) string {
	if !l.bare {
		return s
	}
	return map[string]string{arrow: ">", opens: "→", over: over, waiting: "*", usedCell: "#", restCell: "."}[s]
}

// label is the name of a part of the screen.
func (l look) label(words string) string { return l.plain.Render(caps(words)) }

// stamp is a filled block. Its words are as they come, because they may be a name.
func (l look) stamp(words string) span { return span{" " + words + " ", l.stamped} }

// waits is the stamp for what waits for the operator, and for nothing else.
func (l look) waits(words string) span { return span{" " + words + " ", l.waiting} }

// stampName puts the stamp on the name in a row: the first plain text, or else
// the first word. The signs before it stay outside and keep their colour. The
// spaces around a name become its edges, so that no text moves.
func (l look) stampName(spans []span, room int) []span {
	at := -1
	for i, s := range spans {
		box := slices.Contains([]string{"[x] ", "[ ] ", "(•) ", "( ) "}, s.text)
		if s.style.GetForeground() == l.plain.GetForeground() && strings.TrimSpace(s.text) != "" && !box {
			at = i
			break
		}
	}
	for _, letters := range []string{"abcdefghijklmnopqrstuvwxyz", "0123456789"} {
		for i, s := range spans {
			if at < 0 && strings.ContainsAny(low(s.text), letters) {
				at = i
			}
		}
	}
	if at < 0 {
		return spans
	}
	out := append([]span{}, spans[:at]...)
	name := strings.TrimRight(spans[at].text, " ")
	rest := span{spans[at].text[len(name):], spans[at].style}
	after := slices.DeleteFunc(slices.Clone(spans[at+1:]), func(s span) bool { return s.text == "" })
	if at > 0 {
		if before, ok := strings.CutSuffix(out[at-1].text, " "); ok {
			out[at-1].text, name = before, " "+name
		}
	}
	switch {
	case rest.text != "":
		name, rest.text = name+" ", rest.text[1:]
	case len(after) > 0:
		if next, ok := strings.CutPrefix(after[0].text, " "); ok {
			name, after[0].text = name+" ", next
		}
	case width(spans) < room:
		name += " "
	}
	return append(append(out, span{name, l.stamped}, rest), after...)
}

// tab is a name in a row of which one is chosen.
type tab struct {
	name string
	on   bool
}

// tabRow draws the names, and the lines that go under them. Both are as wide.
func (l look) tabRow(tabs []tab) (names, under []span) {
	for i, t := range tabs {
		if i > 0 {
			names, under = append(names, span{"   ", l.dim}), append(under, span{"   ", l.dim})
		}
		name, st, mark, line := caps(t.name), l.dim, "─", l.line
		if t.on {
			st, mark, line = l.bold, "━", l.accent
		}
		names, under = append(names, span{name, st}), append(under, span{strings.Repeat(mark, cellWidth(name)), line})
	}
	return names, under
}

// clip draws spans in w cells and leaves out what does not fit, without a sign.
func clip(w int, spans []span) string {
	var b strings.Builder
	left := w
	for _, s := range spans {
		t := cut(s.text, left, "")
		if t == "" && s.text != "" {
			break
		}
		b.WriteString(s.style.Render(t))
		left -= cellWidth(t)
	}
	return b.String() + spaces(left)
}

// help is a text that says what is. If its last sentence says what to press, that
// is set apart behind an arrow.
func (l look) help(s string, w int) []string {
	at := strings.LastIndex(s, "Press ")
	if at < 0 || at > 0 && !strings.HasSuffix(s[:at], ". ") || strings.Contains(s[at:], ". ") {
		return wrap(s, w, l.dim)
	}
	return l.todo(s[:at], "press "+s[at+len("Press "):], w)
}

// todo says in grey what is, and in plain text behind an arrow what to do.
func (l look) todo(is, do string, w int) []string {
	sign := l.sign(arrow)
	before := strings.Count(is, sign) // a name in it may hold the same sign
	var out []string
	st := l.dim
	for _, line := range wrap(is+sign+" "+do, w, lipgloss.NewStyle()) {
		var b strings.Builder
		for part := range strings.SplitSeq(line, sign) {
			if b.Len() == 0 || st.GetForeground() == l.plain.GetForeground() {
				b.WriteString(st.Render(part))
				continue
			}
			if before--; before >= 0 {
				b.WriteString(st.Render(sign + part))
				continue
			}
			st = l.plain
			b.WriteString(l.accent.Render(sign) + st.Render(part))
		}
		out = append(out, b.String())
	}
	return out
}

// keys draws the keys of a card, with an arrow in front.
func (l look) keys(w int, hs []hint) string {
	return l.accent.Render(l.sign(arrow)) + " " + l.hints(w-2, hs, nil)
}

// bar shows how much is used of what there is, from 0 to 1. A little shows as
// one cell, and only all of it as full.
func (l look) bar(w int, part float64) []span {
	n := int(part * float64(w))
	if part > 0 {
		n = max(1, n)
	}
	n = max(0, min(n, w))
	return []span{{strings.Repeat(l.sign(usedCell), n), l.accent}, {strings.Repeat(l.sign(restCell), w-n), l.line}}
}

// between is the line from one step to the next.
func (l look) between() string { return l.accent.Render("│") }

// cardTop is the first line of a card in a pane, and onCard puts its lines on a
// flat background. With few colours a line stands over it instead.
func (l look) cardTop(w int) string {
	if l.few {
		return l.stroke(w)
	}
	return l.rule(w)
}

func (l look) onCard(rows []string) []string {
	if l.few {
		return rows
	}
	return flat(rows, lipgloss.Color(raised))
}

// reachSign goes before what the scope says about a target.
func reachSign(x app.Reach) string {
	switch {
	case x.InScope:
		return "●"
	case strings.Contains(x.Verdict, "excluded"):
		return "×"
	}
	return "◌"
}

// used is the time and the budget of a brief, as bars or only as numbers.
func (w *work) used(m *Model, in int, g app.Goal, bars bool) []string {
	l := m.look
	name, used, of, part := "AI tokens", app.Commas(g.Used.Tokens), app.Commas(g.Limits.Tokens), share(float64(g.Used.Tokens), float64(g.Limits.Tokens))
	if g.Limits.Dollars > 0 {
		name, used, of, part = "AI budget", "$"+money(g.Used.Dollars), "$"+money(g.Limits.Dollars), share(g.Used.Dollars, g.Limits.Dollars)
	}
	line := func(name, used, of string, part float64) string {
		value := []span{{used, l.plain}, {" of " + of, l.dim}}
		if size := min(24, in-14-2-width(value)); bars && size >= 8 {
			value = append(append(l.bar(size, part), span{"  ", l.dim}), value...)
		}
		return l.fact(in, name, value...)
	}
	return []string{line("Time", clock(g.Used.Time), timeText(g.Limits.Time), share(float64(g.Used.Time), float64(g.Limits.Time))), line(name, used, of, part)}
}

func share(used, of float64) float64 {
	if of <= 0 {
		return 0
	}
	return used / of
}

// fewColours reports whether a terminal cannot show the background of a flat box.
// NO_COLOR counts as none.
func fewColours(p tea.ColorProfileMsg) bool {
	name := p.String()
	return name != "TrueColor" && name != "ANSI256"
}

// flat puts lines on a background of their own. Each piece of a line ends its
// style with a reset, so the background is set again after each.
func flat(rows []string, c color.Color) []string {
	on, _, _ := strings.Cut(lipgloss.NewStyle().Background(c).Render("x"), "x")
	out := make([]string, len(rows))
	for i, r := range rows {
		for _, reset := range []string{"\x1b[m", "\x1b[0m"} {
			r = strings.ReplaceAll(r, reset, "\x1b[;m"+on)
		}
		out[i] = on + strings.ReplaceAll(r, "\x1b[;m", "\x1b[m") + "\x1b[m"
	}
	return out
}

// flatBox puts lines of the same width in a flat box, with an empty line above and
// below and side cells left and right. Where a terminal has too few colours to
// show it, the box gets a thin line instead.
func (l look) flatBox(rows []string, side int, c color.Color) []string {
	if l.few {
		return strings.Split(lipgloss.NewStyle().Border(lipgloss.NormalBorder()).BorderForeground(l.dim.GetForeground()).
			Render(strings.Join(inset(rows, side-1), "\n")), "\n")
	}
	rows = inset(rows, side)
	empty := spaces(cellWidth(rows[0]))
	return flat(append(append([]string{empty}, rows...), empty), c)
}

// framed draws one line as a field. The sign in front says that it has the keys.
func (l look) framed(line string, keys bool) []string {
	mark := "  "
	if keys {
		mark = l.accent.Render("›") + " "
	}
	if l.few {
		return l.flatBox([]string{mark + line}, 1, nil)
	}
	return l.flatBox([]string{mark + line + "  "}, 0, lipgloss.Color(fieldBack))
}

// modeTabs are the three modes, where they fit beside the whole status. Elsewhere
// the status names the one that is on.
func (m *Model) modeTabs(w int, left, right []span) []tab {
	if w < twoPanes || m.prefs.Compact { // compact leaves out the line that marks the tab
		return nil
	}
	now, n := right[len(right)-1], 0
	var tabs []tab
	for _, mode := range []string{app.Plan, app.Learn, app.Auto} {
		t := tab{name: mode}
		if t.on = strings.HasPrefix(now.text, caps(mode)); t.on {
			t.name = now.text // in Learn with the level
		}
		tabs, n = append(tabs, t), n+cellWidth(t.name)+3
	}
	if 14+width(left)+width(right)-cellWidth(now.text)+n > w-4 {
		return nil
	}
	return tabs
}

// about says what Rogue is and what it promises, on Home and at the first start.
// Each sentence must hold where no firewall enforces the scope, and while a VPN
// connects because its workspace opened: see docs/02-safety.md.
func (l look) about(w int) []string {
	line := func(spans ...span) string { return strings.TrimRight(clip(w, spans), " ") }
	checked := "every command is checked against your scope before it runs."
	if w < cellWidth(checked) {
		checked = "every command is checked against your scope first."
	}
	return []string{
		l.promise(w), "",
		line(span{"you ", l.dim}, l.stamp("PLAN"), span{" it, ", l.dim}, l.stamp("LEARN"), span{" from it, or leave it on ", l.dim}, l.stamp("AUTO"), span{".", l.dim}),
		line(span{checked, l.dim}),
	}
}

func (l look) promise(w int) string {
	return strings.TrimRight(clip(w, []span{{"a workspace for ", l.plain}, l.stamp("AUTHORISED"), {" security testing.", l.plain}}), " ")
}
