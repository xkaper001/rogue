package runner

import (
	"context"
	"errors"
	"io"
	"sync"
)

// Way is a connection to the traffic proxy's helper.
type Way interface {
	io.ReadWriteCloser
	// Done is closed once the helper has ended, or nobody can say.
	Done() <-chan struct{}
	// End says how, after that.
	End() (End, error)
}

// Tunnel is Rogue's connection to the traffic proxy's helper on the tools host.
// It carries bytes. Package proxy knows what they mean.
type Tunnel struct {
	c    *Client
	id   string
	done chan struct{} // closed once the helper has ended, or is out of reach

	mu      sync.Mutex
	changed *sync.Cond
	in      []byte
	room    int // how much the runner may still send
	owed    int
	credit  int  // how much Rogue may still send
	over    bool // nothing passes any more
	asked   bool // the helper was told to stop, or it has ended
	end     End
	err     error
}

// Proxy starts the helper. st holds its limits and what may pass, and no command.
// The tunnel ends with the connection to the tools host, and is never resumed.
func (c *Client) Proxy(ctx context.Context, id string, st Start) (Way, error) {
	c.fit(&st)
	t := &Tunnel{c: c, id: id, done: make(chan struct{}), room: carried, credit: carried}
	t.changed = sync.NewCond(&t.mu)
	c.mu.Lock()
	c.tunnels[id] = t
	c.mu.Unlock()
	ch := c.expect(id, false)
	if err := c.send(Message{Type: "proxy_start", Action: id, Start: &st}); err != nil {
		t.finish(End{}, err)
		c.forget(id, ch)
		return nil, err
	}
	started := make(chan struct{})
	go t.follow(ch, started)
	select {
	case <-started:
		return t, nil
	case <-t.done:
		_, err := t.End()
		if err == nil {
			err = errors.New("the traffic proxy ended at once")
		}
		return nil, err
	case <-ctx.Done():
		_ = t.Close()
		return nil, ctx.Err()
	}
}

// follow hears what becomes of the helper.
func (t *Tunnel) follow(ch chan Message, started chan struct{}) {
	defer t.c.forget(t.id, ch)
	var blocked Message
	for {
		var m Message
		select {
		case m = <-ch:
		case <-t.c.gone:
			t.finish(End{}, ErrGone)
			return
		}
		switch m.Type {
		case "started":
			if started != nil {
				close(started)
				started = nil
			}
		case "blocked":
			blocked = m
		case "ended":
			var end End
			if m.End != nil {
				end = *m.End
			}
			end.Blocked, end.MoreBlocked = blocked.Blocked, blocked.More
			t.finish(end, nil)
			return
		case "error":
			t.finish(End{}, &Error{m.Code, m.Text})
			return
		case lostIt:
			t.finish(End{}, ErrAway)
			return
		}
	}
}

func (t *Tunnel) finish(end End, err error) {
	t.c.mu.Lock()
	delete(t.c.tunnels, t.id)
	t.c.mu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.over, t.asked, t.end, t.err = true, true, end, err
	t.changed.Broadcast()
	close(t.done)
}

// carry takes a message about the proxy. It must not wait, because the messages
// of every tool come after it.
func (c *Client) carry(m Message) {
	c.mu.Lock()
	t := c.tunnels[m.Action]
	c.mu.Unlock()
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case m.Type == "proxy_more":
		t.credit = min(t.credit+max(m.Count, 0), carried)
	case len(m.Data) > t.room:
		t.over = true // the runner does not keep to the rules
	default:
		t.room -= len(m.Data)
		t.in = append(t.in, m.Data...)
	}
	t.changed.Broadcast()
}

// Read implements io.Reader. Only one may read at a time.
func (t *Tunnel) Read(p []byte) (int, error) {
	t.mu.Lock()
	for len(t.in) == 0 && !t.over {
		t.changed.Wait()
	}
	if t.over {
		defer t.mu.Unlock()
		return 0, io.EOF
	}
	n := copy(p, t.in)
	if t.in = t.in[n:]; len(t.in) == 0 {
		t.in = nil
	}
	t.owed += n
	tell := 0
	if t.owed >= carried/4 {
		tell, t.owed = t.owed, 0
		t.room += tell
	}
	t.mu.Unlock()
	if tell > 0 {
		_ = t.c.send(Message{Type: "proxy_more", Action: t.id, Count: tell})
	}
	return n, nil
}

// Write implements io.Writer. It waits while the helper has not taken enough.
func (t *Tunnel) Write(p []byte) (done int, err error) {
	for len(p) > 0 {
		t.mu.Lock()
		for t.credit == 0 && !t.over {
			t.changed.Wait()
		}
		if t.over {
			t.mu.Unlock()
			return done, io.ErrClosedPipe
		}
		n := min(len(p), t.credit, 32<<10)
		t.credit -= n
		t.mu.Unlock()
		if err := t.c.send(Message{Type: "proxy_data", Action: t.id, Data: p[:n]}); err != nil {
			return done, err
		}
		done, p = done+n, p[n:]
	}
	return done, nil
}

// Close stops the helper. What it leaves arrives a moment later, with Done.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	was := t.asked // not over, which also comes from a runner that sends too much
	t.over, t.asked = true, true
	t.changed.Broadcast()
	t.mu.Unlock()
	if was {
		return nil
	}
	return t.c.send(Message{Type: "cancel", Action: t.id})
}

// Done is closed once the helper has ended, or nobody can say.
func (t *Tunnel) Done() <-chan struct{} { return t.done }

// End says how the helper ended, once Done is closed.
func (t *Tunnel) End() (End, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.end, t.err
}

// fit changes a start to the clock and the numbers of the runner.
func (c *Client) fit(st *Start) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !st.EndsAt.IsZero() {
		st.EndsAt = st.EndsAt.Round(0).Add(c.ahead) // the runner goes by its own clock
	}
	if st.Allow != nil {
		st.Allow = &Allow{Number: st.Allow.Number + c.base, Scope: st.Allow.Scope}
	}
}
