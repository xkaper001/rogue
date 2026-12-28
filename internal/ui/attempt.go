package ui

import (
	"context"
	"errors"
	"io"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// attempt is something the operator just did that may need a password for ssh or
// sudo. It runs away from the screen, and only it can open the box for one, so
// nothing in the background and nothing the agent does can.
type attempt struct {
	doing  string // for the last line
	asking *app.Asking
	end    context.CancelFunc
	over   chan struct{} // closed when nothing of it runs any more
	box    *passwordBox  // open just now
	ended  bool          // the operator stopped it
	lost   string        // the program that ended while its question was open
}

// errStopped is why something did not go on after esc.
var errStopped = errors.New("you stopped it")

// try runs f, and then next with what became of it. It tries without a password
// first, because f does. If only the terminal will do, it says why and offers
// that. say is what the terminal then shows.
func (m *Model) try(from context.Context, doing string, f func(context.Context) error, say func(io.Writer), next func(*Model, error) tea.Cmd) tea.Cmd {
	if m.trying != nil {
		return m.tell("Rogue is still starting something else. Try again in a moment.", true)
	}
	ctx, end := context.WithCancel(from)
	t := &attempt{doing: doing, asking: app.NewAsking(), end: end, over: make(chan struct{})}
	m.trying, m.last, m.busy = t, t, doing
	return tea.Batch(t.listen(), func() tea.Msg {
		err := f(t.asking.In(ctx))
		t.asking.Close()
		end()
		close(t.over)
		return then(func(m *Model) tea.Cmd {
			if m.trying != t {
				return nil // somebody left meanwhile
			}
			t.close(m)
			m.trying, m.busy = nil, ""
			err := t.because(err)
			cmd := next(m, err)
			if why := app.NeedsTerminal(err); why != "" && !t.ended {
				cmd = tea.Batch(cmd, m.offerTerminal(why, func(m *Model) tea.Cmd { return m.inTerminal(from, f, say, next) }))
			}
			return cmd
		})
	})
}

// because puts the reason in the words of what the operator saw.
func (t *attempt) because(err error) error {
	switch {
	case err == nil:
		return nil
	case t.ended:
		return errStopped
	case app.Cancelled(err):
		return errors.New("you closed the question")
	case t.lost != "" && app.NeedsTerminal(err) == "":
		return errors.New("the question was closed, because " + t.lost + " ended while it waited for you. " + sentence(err.Error()))
	}
	return err
}

// listen waits for the next question.
func (t *attempt) listen() tea.Cmd {
	return func() tea.Msg {
		q := t.asking.Next()
		if q == nil {
			return nil
		}
		return then(func(m *Model) tea.Cmd {
			if m.trying != t || t.ended {
				q.Cancel()
				return nil
			}
			return t.open(m, q)
		})
	}
}

// open shows the box, and closes it again if nobody waits for the answer any
// more.
func (t *attempt) open(m *Model, q *app.PasswordQuestion) tea.Cmd {
	b := newPasswordBox(m, t, q)
	t.box, m.busy = b, ""
	m.push(b)
	return func() tea.Msg {
		select {
		case <-q.Gone():
		case <-b.closed:
			return nil
		}
		return then(func(m *Model) tea.Cmd {
			if t.box != b {
				return nil
			}
			return tea.Batch(t.close(m), t.listen())
		})
	}
}

// close takes the box away before anybody answered.
func (t *attempt) close(m *Model) tea.Cmd {
	b := t.box
	if b == nil {
		return nil
	}
	if !b.q.Notice && !t.ended {
		t.lost = b.q.Program
	}
	b.q.Cancel()
	b.shut(m)
	return nil
}

// stop ends it, because the operator wants that.
func (t *attempt) stop(m *Model) {
	t.ended = true
	t.end()
	t.close(m)
	m.busy = "Stopping…"
}

// abandon stops whatever is still being started, before the screen it belongs to
// goes away. Nobody hears how it ended.
func (m *Model) abandon() {
	if m.trying != nil {
		m.trying.stop(m)
		m.trying, m.busy = nil, ""
	}
}

// offerTerminal asks before Rogue leaves the screens.
func (m *Model) offerTerminal(why string, yes func(*Model) tea.Cmd) tea.Cmd {
	return m.ask(question{title: "Go on in the terminal?", help: sentence(why) + ". Rogue can leave its screens and let it ask there, and comes back when that is done.", yes: "Yes, in the terminal", no: "No", then: yes})
}

// inTerminal runs f with the terminal free for ssh and sudo. Only a yes leads
// here.
func (m *Model) inTerminal(ctx context.Context, f func(context.Context) error, say func(io.Writer), next func(*Model, error) tea.Cmd) tea.Cmd {
	return m.exec(&handover{say: say, run: func() error { return f(app.InTerminal(ctx)) }}, func(err error) tea.Msg {
		return then(func(m *Model) tea.Cmd { return next(m, err) })
	})
}

// stops says how to stop what the screen waits for, if that is possible.
func (m *Model) stops() string {
	if m.trying == nil || m.trying.ended {
		return ""
	}
	return "  esc stops it"
}
