package app

import "github.com/xkaper001/rogue/internal/casefile"

// Case lets a test do what no screen does yet.
func (w *Workspace) Case() *casefile.Case { return w.e.Case() }
