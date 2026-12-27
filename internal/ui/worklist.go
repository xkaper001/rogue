package ui

import (
	"slices"

	"github.com/xkaper001/rogue/internal/app"
)

// line is a row of the list on the left.
type line struct {
	id, label, right string
	mark             span
	target           *app.Target
}

func (w *work) lines(l look) []line {
	var out []line
	for i := range w.snap.Targets {
		t := &w.snap.Targets[i]
		if !w.filter.match(t.Name) {
			continue
		}
		x := line{id: "target " + t.Name, label: t.Name, target: t, mark: span{"● ", l.good}}
		switch t.State {
		case app.Excluded:
			x.mark, x.right = span{"× ", l.attention}, "excluded"
		case app.NeedsReview:
			x.mark, x.right = span{"◌ ", l.attention}, "review"
		default:
			if t.Kind == app.HostTarget {
				x.right = itoa(t.Open)
			}
		}
		out = append(out, x)
	}
	for _, n := range w.navigation() {
		x := line{id: n, label: n}
		switch n {
		case navFindings:
			x.right = itoa(len(w.onBoard()))
		case navEvidence:
			x.right = itoa(len(w.snap.Evidence))
		case navScope:
			if n := len(w.snap.Scope.Pending); n > 0 {
				x.right = itoa(n) + " to review"
			}
		case navVPN:
			x.right = w.ws.VPNNow().State
		case navServers:
			x.right = itoa(len(w.snap.Servers)) + " on"
			for _, u := range w.snap.Servers {
				if p := w.snap.Proxy; u.Problem != "" || u.Covered && p.On && !p.Up {
					x.mark, x.right = span{"! ", l.attention}, "problem"
				}
			}
		case navJobs:
			if n := len(w.jobs(isBusy)); n > 0 {
				x.right = itoa(n) + " working"
			}
		}
		out = append(out, x)
	}
	return out
}

func (w *work) onBoard() (out []app.Finding) {
	for _, f := range w.snap.Findings {
		if !f.Discarded {
			out = append(out, f)
		}
	}
	return out
}

func (w *work) at(lines []line) int {
	return max(0, slices.IndexFunc(lines, func(x line) bool { return x.id == w.left }))
}

func (w *work) target() (app.Target, bool) {
	for _, t := range w.snap.Targets {
		if "target "+t.Name == w.left {
			return t, true
		}
	}
	return app.Target{}, false
}
