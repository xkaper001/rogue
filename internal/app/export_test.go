package app

import "github.com/xkaper001/rogue/internal/casefile"

// Case lets a test do what no screen does yet.
func (w *Workspace) Case() *casefile.Case { return w.e.Case() }

// BreakLog makes a report as it is after somebody changed the log.
func BreakLog(r *Report, why string) {
	r.facts.broken = why
	r.Checks = r.check()
}
