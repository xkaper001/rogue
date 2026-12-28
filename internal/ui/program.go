package ui

import (
	"context"
	"errors"
	"os"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// Run shows the screens until the operator quits. However it ends, every tool
// is stopped and the workspace is closed before it returns.
func Run(ctx context.Context, a *app.App, opts Options) error {
	_ = os.Unsetenv("TEA_TRACE") // Bubble Tea would write every key to that file, also those of a password
	m := New(a, opts)
	_, err := tea.NewProgram(m, tea.WithContext(ctx), tea.WithFPS(30)).Run()
	if ctx.Err() != nil {
		err = nil // the terminal closed, or somebody stopped Rogue
	}
	return errors.Join(err, m.shutdown())
}

// shutdown closes what quit did not, after a crash or a signal.
func (m *Model) shutdown() error {
	m.cancel()
	if m.last != nil { // it takes away its socket and what it started
		select {
		case <-m.last.over:
		case <-time.After(3 * time.Second):
		}
	}
	if m.work == nil {
		return m.Err
	}
	m.work.stop()
	return errors.Join(m.Err, m.work.ws.Close())
}
