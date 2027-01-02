package app

import (
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

// isLab reports whether everything in a workspace is there to be broken into:
// somebody's own lab, or a training platform. Work for a client never is.
func isLab(r casefile.Revision) bool {
	return r.Terms.Permission == scope.OwnLab || r.Terms.Permission == scope.Training
}

// FlagGoal is a goal to suggest in a lab, in the words that the agent would get.
// It is empty for any other kind of work. It names the chosen target, or the only
// one there is, and never one that may not be tested.
func (s Snapshot) FlagGoal(chosen string) string {
	if !s.Scope.Lab {
		return ""
	}
	where, only := "in this lab", ""
	for _, t := range s.Targets {
		if t.State != InScope {
			continue
		}
		if t.Name == chosen {
			only = chosen
			break
		}
		if only != "" {
			only = " " // several, and none is chosen
			continue
		}
		only = t.Name
	}
	if only != "" && !strings.ContainsFunc(only, func(r rune) bool { return r <= ' ' || r > '~' }) {
		where = "on " + only
	}
	return "Get the flag " + where + ": find a way in, read the flag and show me where it was. Stay inside the scope."
}
