package ui

import (
	"context"
	"maps"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// slowCheck is how long a check may take before the dialog says that it runs.
const slowCheck = 150 * time.Millisecond

// unchecked forgets the check, and stops the one that runs. What is chosen or
// written now has none yet, so nothing of an old one may be shown for it.
func (r *runMenu) unchecked() {
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
	r.asked++
	r.check, r.drawn, r.err, r.scroll, r.more = nil, nil, "", 0, false
	r.checking, r.slow = false, false
}

// look checks the chosen action. Nothing runs.
func (r *runMenu) look(m *Model) tea.Cmd {
	r.unchecked()
	mine, a, command := r.asked, r.actions[r.at], ""
	fields := maps.Clone(a.Fields) // options may change them meanwhile
	if r.own != nil {
		command = r.own.value()
	} else if a.Kind == app.OwnCommand {
		return nil
	}
	if a.Unavailable != "" {
		return nil
	}
	ws := m.work.ws
	ctx, stop := context.WithCancel(m.ctx)
	r.stop, r.checking = stop, true
	check := task(m, func(context.Context) (app.Check, error) {
		if r.call != 0 {
			return ws.CheckCall(ctx, r.call)
		}
		return ws.Check(ctx, a.Kind, fields, command)
	}, func(_ *Model, c app.Check, err error) tea.Cmd {
		stop()
		if mine != r.asked {
			return nil
		}
		r.checking, r.slow = false, false
		if err != nil {
			r.err = sentence(err.Error())
			return nil
		}
		r.check = &c
		return nil
	})
	return tea.Batch(check, tea.Tick(slowCheck, func(time.Time) tea.Msg {
		return then(func(*Model) tea.Cmd {
			r.slow = r.slow || mine == r.asked && r.checking
			return nil
		})
	}))
}

// write opens a command for editing. The chosen action comes back afterwards.
func (r *runMenu) write(m *Model, command, example string) {
	if r.own == nil {
		r.back = r.at
	}
	r.own, r.at = newField(m.look, command, example), len(r.actions)-1
}

// close ends the dialog, and the check that nobody waits for any more.
func (r *runMenu) close(m *Model) {
	r.unchecked()
	m.pop()
}
