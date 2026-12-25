package runner

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
)

var (
	// ErrGone means the runner stopped answering.
	ErrGone = errors.New("the runner stopped")
	// ErrIncomplete means the output does not match what the runner saved.
	ErrIncomplete = errors.New("part of the output is missing")
)

// Error is something the runner refused or could not do.
type Error struct{ Code, Text string }

func (e *Error) Error() string { return e.Text }

// Client is Rogue's side of the connection.
type Client struct {
	link  *link
	close func() error

	mu      sync.Mutex
	waiting map[string]chan Message // by action, or by type for the rest
	gone    chan struct{}

	noGate string // why there is no gateway, or empty
	note   string
}

// Launch starts the runner on this computer. sudo asks for the password in the
// terminal, and Rogue never sees it.
func Launch(ctx context.Context) (*Client, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("sudo", "-p", "Rogue starts each tool as its own user, which needs your password: ", "--", self, "runner")
	// Only until it runs: later messages would land in the middle of the screens.
	early := &earlyOutput{w: os.Stderr}
	defer early.stop()
	cmd.Stderr = early
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the runner: %w", err)
	}
	// Closing the connection is enough: the runner stops its tools and exits.
	stop := func() error { return errors.Join(in.Close(), cmd.Wait()) }
	c, err := connect(ctx, out, in, stop)
	if err != nil {
		_ = in.Close()
		return nil, fmt.Errorf("the runner did not start, so no tool can run: %w", err)
	}
	return c, nil
}

// earlyOutput passes text on until it is told to stop.
type earlyOutput struct {
	mu sync.Mutex
	w  io.Writer
}

func (e *earlyOutput) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.w != nil {
		return e.w.Write(p)
	}
	return len(p), nil
}

func (e *earlyOutput) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.w = nil
}

// WithoutPassword reports whether this user may use sudo without a password.
func WithoutPassword(ctx context.Context) bool {
	// -k ignores a password typed a moment ago.
	return exec.CommandContext(ctx, "sudo", "-k", "-n", "true").Run() == nil
}

func connect(ctx context.Context, in io.Reader, out io.Writer, closer func() error) (*Client, error) {
	c := &Client{link: newLink(in, out), close: closer, waiting: map[string]chan Message{}, gone: make(chan struct{})}
	hello := c.expect("hello")
	go c.listen()
	if err := c.link.send(Message{Type: "hello", Version: Version}); err != nil {
		return nil, err
	}
	select {
	case m := <-hello:
		if m.Version != Version {
			return nil, errors.New("the runner is another version")
		}
		if !m.Gateway {
			c.noGate = cmp.Or(m.Text, "it did not start")
		} else {
			c.note = m.Text
		}
		return c, nil
	case <-c.gone:
		return nil, ErrGone
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) expect(key string) chan Message {
	ch := make(chan Message, 64)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting[key] = ch
	return ch
}

// forget stops waiting. It empties the channel meanwhile, because the listener
// may be handing over one more message.
func (c *Client) forget(key string, ch chan Message) {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
			case <-done:
				return
			}
		}
	}()
	c.mu.Lock()
	delete(c.waiting, key)
	c.mu.Unlock()
	close(done)
}

func (c *Client) listen() {
	defer close(c.gone)
	for {
		m, err := c.link.receive()
		if err != nil {
			return
		}
		key := m.Action
		if m.Type == "fetched" || m.Type == "deleted" || key == "" {
			key = m.Type
		}
		// The lock is held while handing over, so that forget can be sure
		// nothing more arrives.
		c.mu.Lock()
		if ch := c.waiting[key]; ch != nil {
			ch <- m
		}
		c.mu.Unlock()
	}
}

// Gateway reports whether the gateway is running, and if not, why.
func (c *Client) Gateway() (on bool, why string) { return c.noGate == "", c.noGate }

// Note says what the gateway changes on the tools host, or nothing.
func (c *Client) Note() string { return c.note }

// Allow changes what may pass the gateway, and returns once it holds.
func (c *Client) Allow(ctx context.Context, a Allow) error {
	ch := c.expect("allowed")
	defer c.forget("allowed", ch)
	if err := c.link.send(Message{Type: "allow", Allow: &a}); err != nil {
		return errors.Join(ErrGone, err)
	}
	select {
	case m := <-ch:
		if m.Code != "" {
			return &Error{m.Code, m.Text}
		}
		return nil
	case <-c.gone:
		return ErrGone
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close ends the connection. The runner stops every tool.
func (c *Client) Close() error { return c.close() }

// Gone is closed when the runner has stopped.
func (c *Client) Gone() <-chan struct{} { return c.gone }

// Run starts an action and waits until it has ended. When ctx ends, it asks the
// runner to stop the tool, and returns once the runner says it did.
func (c *Client) Run(ctx context.Context, id string, st Start, stdout, stderr io.Writer, started func(Tool)) (End, error) {
	ch := c.expect(id)
	defer c.forget(id, ch)
	if err := c.link.send(Message{Type: "start", Action: id, Start: &st}); err != nil {
		return End{}, errors.Join(ErrGone, err)
	}
	var blocked []gateway.Blocked
	var more bool
	sinks := map[string]*sink{Stdout: newSink(stdout), Stderr: newSink(stderr)}
	stop, gone := ctx.Done(), c.gone
	var late <-chan time.Time
	for {
		var m Message
		select {
		case <-stop:
			stop, late = nil, time.After(gentle+20*time.Second)
			if err := c.link.send(Message{Type: "cancel", Action: id}); err != nil {
				return End{}, errors.Join(ErrGone, err)
			}
			continue
		case <-late:
			return End{}, errors.New("the runner did not confirm that the tool stopped")
		case m = <-ch:
		case <-gone:
			// What arrived before the runner stopped still counts.
			select {
			case m = <-ch:
			default:
				return End{}, ErrGone
			}
		}
		switch m.Type {
		case "started":
			if started != nil && m.Tool != nil {
				started(*m.Tool)
			}
		case "output":
			if s := sinks[m.Stream]; s != nil {
				s.add(m.Position, m.Data)
			}
		case "blocked":
			blocked, more = append(blocked, m.Blocked...), more || m.More
		case "error":
			return End{}, &Error{m.Code, m.Text}
		case "status":
			return End{}, errors.New("the runner has already seen this action")
		case "ended":
			if m.End == nil {
				return End{}, errors.New("the runner sent no result")
			}
			m.End.Blocked, m.End.MoreBlocked = blocked, more
			var err error
			for name, s := range sinks {
				if s.err != nil {
					err = errors.Join(err, s.err)
				} else if s.sums() != m.End.Output[name] {
					err = errors.Join(err, ErrIncomplete)
				}
			}
			return *m.End, err
		}
	}
}

// Fetch copies a whole stream again and checks it. Use it for one stream at a
// time.
func (c *Client) Fetch(ctx context.Context, id, stream string, want Sums, w io.Writer) error {
	ch := c.expect("fetched")
	defer c.forget("fetched", ch)
	s := newSink(w)
	for s.size < want.Size {
		if err := c.link.send(Message{Type: "fetch", Action: id, Stream: stream, Position: s.size}); err != nil {
			return err
		}
		select {
		case m := <-ch:
			if len(m.Data) == 0 {
				return ErrIncomplete
			}
			s.add(m.Position, m.Data)
			if s.err != nil {
				return s.err
			}
		case <-c.gone:
			return ErrGone
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.sums() != want {
		return ErrIncomplete
	}
	return nil
}

// Delete tells the runner that the output is safely saved.
func (c *Client) Delete(id string) error {
	return c.link.send(Message{Type: "delete", Action: id})
}

// Inventory lists the tools Rogue knows that the host has.
func (c *Client) Inventory(ctx context.Context) ([]Tool, error) {
	ch := c.expect("inventory")
	defer c.forget("inventory", ch)
	if err := c.link.send(Message{Type: "inventory"}); err != nil {
		return nil, err
	}
	select {
	case m := <-ch:
		return m.Tools, nil
	case <-c.gone:
		return nil, ErrGone
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// sink writes output in order and notices a gap.
type sink struct {
	w    io.Writer
	hash hash.Hash
	size int64
	err  error
}

func newSink(w io.Writer) *sink { return &sink{w: w, hash: sha256.New()} }

func (s *sink) add(at int64, data []byte) {
	if s.err != nil || at != s.size {
		return // the final check reports it
	}
	if _, err := s.w.Write(data); err != nil {
		s.err = fmt.Errorf("saving the output: %w", err)
		return
	}
	s.hash.Write(data)
	s.size += int64(len(data))
}

func (s *sink) sums() Sums { return Sums{Size: s.size, SHA256: hex.EncodeToString(s.hash.Sum(nil))} }
