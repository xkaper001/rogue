package app

import (
	"context"

	"github.com/xkaper001/rogue/internal/casefile"
)

// Case lets a test do what no screen does yet.
func (w *Workspace) Case() *casefile.Case { return w.e.Case() }

// BreakLog makes a report as it is after somebody changed the log.
func BreakLog(r *Report, why string) {
	r.facts.broken = why
	r.Checks = r.check()
}

// AddCredentialForTest saves a credential, which only the command line can do.
func (w *Workspace) AddCredentialForTest(name, value string) error {
	return w.e.AddKeychainCredential(context.Background(), name, value)
}

// ExportName is how the file of a workspace with this name starts.
func ExportName(workspace string) string {
	x := &exporter{r: &Report{facts: reportFacts{name: workspace}}, clean: func(s string) string { return s }}
	return x.name()
}
