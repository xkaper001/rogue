package ui

import (
	"bytes"
	"encoding/json"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// callRows shows a call to a server: which one, which tool, and exactly what is
// sent. Every character that is not plain is written as a code.
func callRows(l look, c app.Call, w, label int) []string {
	fact := func(name string, s span) string {
		name = low(name)
		return paint(w, nil, span{name + spaces(label-cellWidth(name)), l.dim}, s)
	}
	out := []string{fact("Server", span{c.Server, l.bold})}
	if c.Title == "" || c.Title == strings.ReplaceAll(c.Tool, "_", " ") {
		out = append(out, fact("Tool", span{c.Tool, l.bold}))
	} else {
		out = append(out, fact("Tool", span{c.Title, l.bold}), fact("", span{c.Tool, l.dim}))
	}
	out = append(out, l.dim.Render("sends exactly this"))
	for _, line := range inputLines(c.Input) {
		out = append(out, wrapCommand(line, w, l.plain)...)
	}
	return out
}

// inputLines breaks the input of a call for reading. It adds only line breaks and
// spaces between the parts, so nothing in it can hide.
func inputLines(input string) (out []string) {
	var b bytes.Buffer
	if err := json.Indent(&b, []byte(input), "", " "); err != nil {
		b.Reset()
		b.WriteString(input)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if line = strings.TrimSpace(line); line == "{" || line == "}" {
			continue
		}
		// A request reads better with one header on each line.
		parts := strings.SplitAfter(line, `\n`)
		for i, p := range parts {
			if p != "" && !(i == len(parts)-1 && strings.Trim(p, `",`) == "" && i > 0) {
				out = append(out, p)
			} else if p != "" {
				out[len(out)-1] += p
			}
		}
	}
	if len(out) == 0 {
		out = []string{"nothing"}
	}
	return out
}

// place says where an action runs, and what holds it to the scope.
func (m *Model) place(k app.Check) (name string, s []span) {
	l := m.look
	switch {
	case k.Call == nil:
		return "Runs on", []span{{m.work.ws.Host().Name + ", ", l.plain}, m.firewall()}
	case k.Call.Covered:
		return "Traffic", []span{{"through Rogue’s firewall", l.plain}}
	}
	return "Traffic", []span{{"outside Rogue’s firewall", l.attention}}
}

// tryJob opens what the agent suggested or skipped, so that the operator can
// start it. It is checked and shown again first.
func (m *Model) tryJob(j app.Job) tea.Cmd {
	if !j.Call {
		return m.runCommand(j.Command)
	}
	look := func(m *Model) tea.Cmd {
		r := &runMenu{title: "Use a server", actions: []app.Action{{Title: "Use a server"}}, call: j.ID, since: m.opts.Now()}
		m.push(r)
		return r.look(m)
	}
	if m.work.ws.Host().Remote { // only some calls go there, and readyFor asks about those
		return look(m)
	}
	return m.withPermission(look)
}

// readyFor gets everything ready that an action needs, then goes on. A call needs
// the tools host only if its traffic goes through there.
func (m *Model) readyFor(k app.Check, failed string, next func(*Model) tea.Cmd) tea.Cmd {
	if k.Call != nil && !k.Call.Covered {
		return next(m)
	}
	return m.beforeRun(func(m *Model) tea.Cmd {
		if m.work.ws.Ready() {
			return next(m)
		}
		return m.prepare(failed, next)
	})
}
