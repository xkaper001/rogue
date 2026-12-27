package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
)

// The traffic proxy's helper runs like a tool: in the sandbox, as a user of its
// own, in a network that ends at the gateway. See docs/12-runner-protocol.md. This
// side is root, so it only moves bytes between Rogue and the helper, and reads
// none of them.

// carried is how many bytes may be on their way in one direction. It is small,
// so that they never hold up another message for long.
const carried = 256 << 10

// carrier holds what is on its way to and from the helper.
type carrier struct {
	id   string
	tell func(Message) error
	stop context.CancelCauseFunc // set before anything is carried

	mu      sync.Mutex
	changed *sync.Cond
	in      []byte
	held    int // of what Rogue sent, how much the helper has not taken
	credit  int // how much Rogue still takes
	over    bool
}

func newCarrier(id string, tell func(Message) error) *carrier {
	c := &carrier{id: id, tell: tell, credit: carried}
	c.changed = sync.NewCond(&c.mu)
	return c
}

// carry handles a message about the proxy. It must not wait, because the messages
// of every tool come after it.
func (s *server) carry(m Message) {
	s.mu.Lock()
	a := s.actions[m.Action]
	s.mu.Unlock()
	if a == nil || a.carrier == nil {
		return // it ended a moment ago
	}
	c := a.carrier
	c.mu.Lock()
	defer c.mu.Unlock()
	if m.Type == "proxy_more" {
		if m.Count < 0 || m.Count > carried {
			c.stop(stopReason(BrokeRules))
			return
		}
		c.credit = min(c.credit+m.Count, carried)
	} else {
		if c.held+len(m.Data) > carried {
			c.stop(stopReason(BrokeRules))
			return
		}
		c.in, c.held = append(c.in, m.Data...), c.held+len(m.Data)
	}
	c.changed.Broadcast()
}

func (c *carrier) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.over = true
	c.changed.Broadcast()
}

// give passes on what Rogue sent, until the helper is gone.
func (c *carrier) give(w io.WriteCloser) {
	defer w.Close()
	for {
		c.mu.Lock()
		for len(c.in) == 0 && !c.over {
			c.changed.Wait()
		}
		b, over := c.in, c.over
		c.in = nil
		c.mu.Unlock()
		if over {
			return
		}
		if _, err := w.Write(b); err != nil {
			return
		}
		c.mu.Lock()
		c.held -= len(b)
		c.mu.Unlock()
		if c.tell(Message{Type: "proxy_more", Action: c.id, Count: len(b)}) != nil {
			return
		}
	}
}

// take passes on what the helper says, no faster than Rogue takes it.
func (c *carrier) take(r io.Reader) {
	buf := make([]byte, 32<<10)
	for {
		c.mu.Lock()
		for c.credit == 0 && !c.over {
			c.changed.Wait()
		}
		room, over := min(c.credit, len(buf)), c.over
		c.mu.Unlock()
		if over {
			return
		}
		n, err := r.Read(buf[:room])
		if n > 0 {
			c.mu.Lock()
			c.credit -= n
			c.mu.Unlock()
			if c.tell(Message{Type: "proxy_data", Action: c.id, Data: buf[:n]}) != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

var errProxyOrder = errors.New("the proxy takes no command, files or rights, and needs a list of what may pass")

// startProxy starts the helper. Without the gateway there is none, whatever the
// operator allowed.
func (s *server) startProxy(id string, st *Start) error {
	if id == "" || st == nil || len(st.Argv)+len(st.Files)+len(st.Env) > 0 || st.RawSockets || st.Unprotected || st.Allow == nil {
		return s.fail(id, "refused", errProxyOrder.Error())
	}
	if err := st.limits(); err != nil {
		return s.fail(id, "refused", err.Error())
	}
	if s.gate == nil {
		return s.fail(id, "no_gateway", "the traffic proxy never runs without the gateway, which could not start: "+s.noGate)
	}
	s.mu.Lock()
	taken := s.actions[id] != nil
	s.mu.Unlock()
	if taken {
		return s.fail(id, "refused", "this ID is in use")
	}
	if code, text := s.notNow(st); code != "" {
		return s.fail(id, code, text)
	}
	run := *st
	run.Argv = []string{"rogue", "runner", "proxy"}
	return s.begin(id, Tool{Name: "rogue", Path: "/proc/self/exe"}, &run, newCarrier(id, s.tell))
}

// endProxy stops the proxy of a connection that is gone. It is never resumed.
func (s *server) endProxy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.actions {
		if a.carrier != nil && a.cancel != nil {
			a.cancel(stopReason(Alone))
		}
	}
}

// forgetProxy leaves nothing behind.
func (s *server) forgetProxy(id string, a *running) {
	if a.carrier == nil {
		return
	}
	a.carrier.end()
	s.mu.Lock()
	delete(s.actions, id)
	s.mu.Unlock()
	_ = os.RemoveAll(a.folder)
}
