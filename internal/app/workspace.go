package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
)

const (
	batchTime = 33 * time.Millisecond // about 30 updates a second
	tailLines = 400                   // output lines kept for a running action
	tailBytes = 2000                  // of one line
)

// Workspace is an open workspace.
type Workspace struct {
	a        *App
	e        *engine.Engine
	folder   string
	terminal atomic.Bool // sudo may ask for a password now

	agent    *agent.Agent
	mode     atomic.Value // action.Mode
	agentNow atomic.Pointer[AgentView]
	looking  sync.Mutex // so that an older view never replaces a newer one

	studying sync.Mutex // held while the place in the lesson changes

	mu     sync.Mutex
	wake   chan struct{}
	reload bool
	tails  map[int64]*tail
	notes  []Note
	ended  []Ended
}

// Note is something the operator should know about an action.
type Note struct {
	Action int64
	Text   string
}

// Ended says that an action is over.
type Ended struct {
	Action        int64
	State, Reason string
}

// Update is what changed since the last one.
type Update struct {
	Reload bool               // the saved case changed
	Tails  map[int64][]string // the newest output of each running action
	Notes  []Note
	Ended  []Ended
	Agent  AgentView
}

func newWorkspace(a *App) *Workspace {
	return &Workspace{a: a, wake: make(chan struct{}, 1), tails: map[int64]*tail{}}
}

// tail keeps the last lines of an output, with nothing in them that could
// control the terminal.
type tail struct {
	lines   []string
	streams map[string]*Screen
	changed bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.changed = true
	for i, part := range strings.Split(string(p), "\n") {
		if i > 0 || len(t.lines) == 0 {
			t.lines = append(t.lines, "")
		}
		last := &t.lines[len(t.lines)-1]
		if room := tailBytes - len(*last); room > 0 {
			*last += strings.ToValidUTF8(part[:min(len(part), room)], "")
		}
	}
	if extra := len(t.lines) - tailLines; extra > 0 {
		t.lines = slices.Delete(t.lines, 0, extra)
	}
	return len(p), nil
}

// event is called by the engine. It only takes notes, so it never waits.
func (w *Workspace) event(ev engine.Event) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ev.Text != "" {
		t := w.tails[ev.Action]
		if t == nil {
			t = &tail{streams: map[string]*Screen{}}
			w.tails[ev.Action] = t
		}
		if t.streams[ev.Stream] == nil {
			t.streams[ev.Stream] = &Screen{W: t}
		}
		t.streams[ev.Stream].Add(ev.Text)
	} else {
		w.reload = true
	}
	if ev.Note != "" {
		w.notes = append(w.notes, Note{ev.Action, ev.Note})
	}
	switch ev.State {
	case casefile.StateDone, casefile.StateFailed, casefile.StateRefused, casefile.StateInterrupted, casefile.StateCancelled:
		w.ended = append(w.ended, Ended{ev.Action, string(ev.State), ev.Reason})
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Next waits until something changes. It returns false once ctx ends.
func (w *Workspace) Next(ctx context.Context) (Update, bool) {
	select {
	case <-w.wake:
	case <-ctx.Done():
		return Update{}, false
	}
	select { // let more arrive, so that fast output does not redraw all the time
	case <-time.After(batchTime):
	case <-ctx.Done():
		return Update{}, false
	}
	doing := w.Agent()
	w.mu.Lock()
	defer w.mu.Unlock()
	u := Update{Agent: doing, Reload: w.reload, Notes: w.notes, Ended: w.ended, Tails: map[int64][]string{}}
	for id, t := range w.tails {
		if t.changed {
			t.changed = false
			u.Tails[id] = slices.Clone(t.lines)
		}
	}
	for _, e := range w.ended {
		delete(w.tails, e.Action)
	}
	w.reload, w.notes, w.ended = false, nil, nil
	return u, true
}

// Close stops everything that runs, and closes the workspace.
func (w *Workspace) Close() error {
	review, err := w.toReview(context.Background())
	if err == nil {
		err = w.a.remember(w.folder, func(r *recent) { r.Used, r.Review = time.Now(), review })
	}
	err = errors.Join(err, w.rememberServers())
	if w.agent != nil {
		err = errors.Join(err, w.agent.Close()) // before the engine, which it uses
	}
	return errors.Join(err, w.e.Close())
}

func (w *Workspace) toReview(ctx context.Context) (n int, err error) {
	all, err := w.e.Case().Findings(ctx)
	for _, f := range all {
		if f.State == casefile.NeedsReview && !f.Discarded {
			n++
		}
	}
	return n, err
}

// Folder is where the workspace is.
func (w *Workspace) Folder() string { return w.folder }

// Busy counts the actions that run or wait.
func (w *Workspace) Busy() int { return len(w.e.Working()) }

// Stop ends an action, and returns once it has ended.
func (w *Workspace) Stop(ctx context.Context, id int64) error {
	err := w.e.Cancel(ctx, id)
	if errors.Is(err, casefile.ErrWrongState) {
		return nil // it ended in the meantime
	}
	return err
}
