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
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/runner/gateway"
)

var (
	// ErrGone means the runner stopped answering.
	ErrGone = errors.New("the runner stopped")
	// ErrAway means that there is no connection to the tools host just now.
	ErrAway = errors.New("there is no connection to the tools host")
	// ErrLeft means that Rogue closed the connection and the tool runs on.
	ErrLeft = errors.New("the tool is still running on the tools host")
	// ErrIncomplete means the output does not match what the runner saved.
	ErrIncomplete = errors.New("part of the output is missing")
)

// Error is something the runner refused or could not do.
type Error struct{ Code, Text string }

func (e *Error) Error() string { return e.Text }

// Client is Rogue's side of the connection.
type Client struct {
	workspace string
	dial      func(context.Context) (*pipe, error) // nil if the runner ends with the connection
	changed   func(up bool)                        // called when the connection is lost or back
	silence   time.Duration
	beat      time.Duration
	gaps      []time.Duration // between attempts to connect again

	ctx  context.Context // ends with Close
	stop context.CancelFunc

	mu      sync.Mutex
	pipe    *pipe // nil while there is no connection
	closed  bool
	tunnels map[string]*Tunnel
	problem error // why the last attempt to connect failed
	hurry   chan struct{}

	// Apart from mu, because handing over a message can wait for someone who is
	// just sending one.
	handing sync.Mutex
	waiting map[string]waiter // by action, or by type for the rest

	gone chan struct{}

	noGate    string // why there is no gateway, or empty
	note      string
	addresses []netip.Addr
	vpn       VPNState       // guarded by mu
	onVPN     func(VPNState) // the same
	base      int64          // the number of the list in force when Rogue came
	ahead     time.Duration  // how far the clock of the tools host is ahead
}

type waiter struct {
	ch     chan Message
	action bool // it outlives a lost connection
}

// pipe is one connection to the runner.
type pipe struct {
	*link
	heard atomic.Int64 // when the runner last said something
}

func newPipe(in io.Reader, out io.Writer, closer func() error) *pipe {
	p := &pipe{link: newLink(in, out)}
	p.closer = sync.OnceValue(closer)
	return p
}

// These two come from the client itself, to whoever waits for the runner.
const (
	lostIt = "lost"
	backIt = "back"
)

// Launch starts the runner on this computer. sudo asks for the password in the
// terminal, or in Rogue's own box if the context leads there.
func Launch(ctx context.Context) (*Client, error) {
	if ask := askpass.From(ctx); ask != nil {
		return launchAsking(ctx, ask)
	}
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

// Wire is a way to reach a runner that stays: the input and output of Connect on
// the tools host.
type Wire struct {
	From  io.Reader
	To    io.Writer
	Close func() error
}

// Join talks to a workspace's runner on a remote host. It fails with ErrNone if
// that is not running. When the connection is lost it calls dial again, and tells
// changed about both.
func Join(ctx context.Context, workspace string, dial func(context.Context) (Wire, error), changed func(up bool)) (*Client, error) {
	c := newClient(workspace)
	c.changed = changed
	c.dial = func(ctx context.Context) (*pipe, error) {
		w, err := dial(ctx)
		if err != nil {
			c.trouble(err)
			return nil, err
		}
		type answer struct {
			there bool
			err   error
		}
		got := make(chan answer, 1)
		go func() {
			there, err := awaitMarker(w.From)
			got <- answer{there, err}
		}()
		var a answer
		select {
		case a = <-got:
		case <-ctx.Done():
			a.err = ctx.Err()
		}
		if a.err != nil || !a.there {
			_ = w.Close()
			if a.err == nil {
				a.err = ErrNone
			}
			c.trouble(a.err)
			return nil, a.err
		}
		c.trouble(nil)
		return newPipe(w.From, w.To, w.Close), nil
	}
	if err := c.join(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) trouble(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.problem = err
}

// Trouble says why there is no connection, as far as Rogue knows.
func (c *Client) Trouble() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.problem
}

// Hurry tries to connect again now, instead of after the usual gap.
func (c *Client) Hurry() {
	select {
	case c.hurry <- struct{}{}:
	default:
	}
}

func newClient(workspace string) *Client {
	c := &Client{workspace: workspace, silence: silence, beat: heartbeat, waiting: map[string]waiter{}, tunnels: map[string]*Tunnel{}, gone: make(chan struct{}), hurry: make(chan struct{}, 1),
		gaps: []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute}}
	c.ctx, c.stop = context.WithCancel(context.Background())
	return c
}

// connect talks to a runner that ends with the connection.
func connect(ctx context.Context, in io.Reader, out io.Writer, closer func() error) (*Client, error) {
	c, p := newClient(""), newPipe(in, out, closer)
	hello, err := c.greet(ctx, p)
	if err != nil {
		c.stop()
		return nil, err
	}
	c.meet(hello)
	c.heardVPN(hello.VPN)
	c.pipe = p
	go c.listen(p)
	return c, nil
}

// ErrNone means that the workspace has no runner on the tools host.
var ErrNone = errors.New("the runner is not there any more")

// join talks to a runner that stays, and connects again whenever the connection
// is lost.
func (c *Client) join(ctx context.Context) error {
	p, hello, err := c.reach(ctx)
	if err != nil {
		c.stop()
		return err
	}
	c.meet(hello)
	c.heardVPN(hello.VPN)
	c.pipe = p
	go c.listen(p)
	return nil
}

func (c *Client) reach(ctx context.Context) (*pipe, Message, error) {
	p, err := c.dial(ctx)
	if err != nil {
		return nil, Message{}, err
	}
	hello, err := c.greet(ctx, p)
	if err != nil {
		p.close()
	}
	return p, hello, err
}

// greet exchanges the first messages.
func (c *Client) greet(ctx context.Context, p *pipe) (Message, error) {
	type answer struct {
		m   Message
		err error
	}
	got := make(chan answer, 1)
	begin := time.Now()
	go func() {
		err := p.send(Message{Type: "hello", Version: Version, Workspace: c.workspace})
		var m Message
		if err == nil {
			m, err = p.receive()
		}
		got <- answer{m, err}
	}()
	select {
	case a := <-got:
		switch {
		case a.err != nil:
			return a.m, ErrGone
		case a.m.Type == "error":
			return a.m, &Error{a.m.Code, a.m.Text}
		case a.m.Type != "hello" || a.m.Version != Version:
			return a.m, &Error{"version", "the runner is another version"}
		}
		// The answer was written about halfway.
		c.mu.Lock()
		c.ahead = 0
		if !a.m.Now.IsZero() {
			c.ahead = a.m.Now.Sub(begin.Add(time.Since(begin) / 2).Round(0))
		}
		c.mu.Unlock()
		return a.m, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

// meet notes what the runner said at the first meeting.
func (c *Client) meet(hello Message) {
	c.base, c.addresses = hello.Allowed, hello.Addresses
	if !hello.Gateway {
		c.noGate = cmp.Or(hello.Text, "it did not start")
	} else {
		c.note = hello.Text
	}
}

func (c *Client) expect(key string, action bool) chan Message {
	ch := make(chan Message, 64)
	c.handing.Lock()
	defer c.handing.Unlock()
	c.waiting[key] = waiter{ch, action}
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
	c.handing.Lock()
	if c.waiting[key].ch == ch {
		delete(c.waiting, key)
	}
	c.handing.Unlock()
	close(done)
}

// send fails with ErrAway while there is no connection.
func (c *Client) send(m Message) error {
	c.mu.Lock()
	p := c.pipe
	c.mu.Unlock()
	if p == nil {
		return ErrAway
	}
	if err := p.send(m); err != nil {
		if c.dial == nil {
			return errors.Join(ErrGone, err)
		}
		return errCut
	}
	return nil
}

// errCut means that the connection broke while sending, so the message may have
// arrived.
var errCut = fmt.Errorf("%w any more", ErrAway)

func (c *Client) listen(p *pipe) {
	p.heard.Store(time.Now().UnixNano())
	done := make(chan struct{})
	if c.dial != nil {
		go c.keep(p, done)
	}
	for {
		m, err := p.receive()
		if err != nil {
			break
		}
		p.heard.Store(time.Now().UnixNano())
		c.hand(m)
	}
	close(done)
	p.close()
	c.mu.Lock()
	c.pipe = nil
	again := c.dial != nil && !c.closed
	c.mu.Unlock()
	if !again {
		c.finish()
	} else {
		c.tellAll(Message{Type: lostIt}, false)
		if c.changed != nil {
			c.changed(false)
		}
		c.reconnect()
	}
}

// hand gives a message to whoever waits for it. The lock is held meanwhile, so
// that forget can be sure nothing more arrives.
func (c *Client) hand(m Message) {
	switch m.Type {
	case "vpn_state":
		c.heardVPN(m.VPN)
	case "proxy_data", "proxy_more":
		c.carry(m)
		return
	}
	c.handing.Lock()
	defer c.handing.Unlock()
	key := m.Action
	if m.Type == "fetched" || m.Type == "deleted" || m.Type == "error" {
		// Fetch asks for the same action, after its tool has ended.
		if w, ok := c.waiting["fetched "+m.Action]; ok {
			w.ch <- m
			return
		}
	}
	if m.Type == "deleted" || key == "" {
		key = m.Type
	}
	if w, ok := c.waiting[key]; ok {
		w.ch <- m
	}
}

// keep notices when the other side has gone quiet. A dropped network says
// nothing by itself.
func (c *Client) keep(p *pipe, done chan struct{}) {
	go func() {
		tick := time.NewTicker(c.beat)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				_ = p.send(Message{Type: "ping"}) // may block, which is why it is on its own
			case <-done:
				return
			}
		}
	}()
	tick := time.NewTicker(max(c.silence/20, time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if since(time.Unix(0, p.heard.Load()), time.Now()) > c.silence {
				p.close()
				return
			}
		case <-done:
			return
		}
	}
}

// reconnect tries again with growing gaps, until it works, the runner turns out
// to be gone, or Rogue closes.
func (c *Client) reconnect() {
	for try := 0; ; try++ {
		select {
		case <-time.After(c.gaps[min(try, len(c.gaps)-1)]):
		case <-c.hurry:
		case <-c.ctx.Done():
			c.finish()
			return
		}
		ctx, cancel := context.WithTimeout(c.ctx, c.silence)
		p, hello, err := c.reach(ctx)
		cancel()
		var refused *Error
		if errors.Is(err, ErrNone) || errors.As(err, &refused) {
			c.finish()
			return
		} else if err != nil {
			continue
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			p.close()
			c.finish()
			return
		}
		c.pipe = p
		c.mu.Unlock()
		c.heardVPN(hello.VPN)
		go c.listen(p)
		// First whoever knows the scope, then the actions.
		if c.changed != nil {
			c.changed(true)
		}
		c.tellAll(Message{Type: backIt}, true)
		return
	}
}

func (c *Client) finish() { close(c.gone) }

func (c *Client) tellAll(m Message, actions bool) {
	c.handing.Lock()
	defer c.handing.Unlock()
	for _, w := range c.waiting {
		if w.action || !actions {
			w.ch <- m
		}
	}
}

// Up reports whether there is a connection just now.
func (c *Client) Up() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pipe != nil
}

// Gateway reports whether the gateway is running, and if not, why.
func (c *Client) Gateway() (on bool, why string) { return c.noGate == "", c.noGate }

// Addresses lists the tools host's own addresses.
func (c *Client) Addresses() []netip.Addr { return c.addresses }

// Note says what the gateway changes on the tools host, or nothing.
func (c *Client) Note() string { return c.note }

// Allow changes what may pass the gateway, and returns once it holds.
func (c *Client) Allow(ctx context.Context, a Allow) error {
	a.Number += c.base
	m, err := c.request(ctx, "allowed", Message{Type: "allow", Allow: &a})
	if err == nil && m.Code != "" {
		err = &Error{m.Code, m.Text}
	}
	return err
}

// request sends a message that belongs to no action, and waits for its answer.
func (c *Client) request(ctx context.Context, answer string, m Message) (Message, error) {
	ch := c.expect(answer, false)
	defer c.forget(answer, ch)
	if err := c.send(m); err != nil {
		return Message{}, err
	}
	select {
	case m := <-ch:
		if m.Type == lostIt {
			return m, ErrAway
		}
		return m, nil
	case <-c.gone:
		return Message{}, ErrGone
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

// Close ends the connection. A runner on this computer stops every tool. One on
// a remote host lets running tools go on for a while.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	p := c.pipe
	c.mu.Unlock()
	defer c.stop()
	if p == nil {
		return nil
	}
	if c.dial != nil {
		go func() { _ = p.send(Message{Type: "bye"}) }()
		select {
		case <-c.gone: // the runner answers by closing the connection
		case <-time.After(5 * time.Second): // the network is gone
		}
		p.close()
		return nil
	}
	return p.closer()
}

// Gone is closed when the runner has stopped.
func (c *Client) Gone() <-chan struct{} { return c.gone }

// Run starts an action and waits until it has ended. When ctx ends, it asks the
// runner to stop the tool, and returns once the runner says it did. If the
// connection to a remote host is lost, it goes on once that is back.
func (c *Client) Run(ctx context.Context, id string, st Start, stdout, stderr io.Writer, started func(Tool)) (End, error) {
	c.fit(&st)
	return c.watch(ctx, id, Message{Type: "start", Action: id, Start: &st}, stdout, stderr, started)
}

// Resume waits for an action that an earlier Rogue started, and collects all of
// its output from the beginning.
func (c *Client) Resume(ctx context.Context, id string, stdout, stderr io.Writer, started func(Tool)) (End, error) {
	return c.watch(ctx, id, Message{Type: "follow", Action: id}, stdout, stderr, started)
}

func (c *Client) watch(ctx context.Context, id string, first Message, stdout, stderr io.Writer, started func(Tool)) (End, error) {
	ch := c.expect(id, true)
	defer c.forget(id, ch)
	// Nothing new starts without a connection. If it broke meanwhile, only the
	// runner knows whether the tool started, and is asked later.
	if err := c.send(first); errors.Is(err, ErrGone) || errors.Is(err, ErrAway) && err != errCut && first.Type == "start" {
		return End{}, err
	}
	var blocked []gateway.Blocked
	var more bool
	var end *End
	sinks := map[string]*sink{Stdout: newSink(stdout), Stderr: newSink(stderr)}
	asked := map[string]bool{} // streams with a fetch on its way
	catchUp := func(name string) {
		if !asked[name] {
			// If this fails, the connection is lost and everything is asked again.
			asked[name] = c.send(Message{Type: "fetch", Action: id, Stream: name, Position: sinks[name].size}) == nil
		}
	}
	stop, gone := ctx.Done(), c.gone
	var late <-chan time.Time
	stopping := false
	for {
		if end != nil {
			missing := behind(sinks, end)
			if missing == "" {
				return settle(end, blocked, more, sinks)
			}
			catchUp(missing)
		}
		var m Message
		select {
		case <-stop:
			stop, stopping, late = nil, true, time.After(gentle+20*time.Second)
			if err := c.send(Message{Type: "cancel", Action: id}); errors.Is(err, ErrGone) {
				return End{}, err
			}
			continue
		case <-late:
			if !c.Up() {
				late = nil // it is asked again once there is a connection
				continue
			}
			return End{}, errors.New("the runner did not confirm that the tool stopped")
		case m = <-ch:
		case <-gone:
			// What arrived before the runner stopped still counts.
			select {
			case m = <-ch:
			default:
				return End{}, c.parting()
			}
		}
		switch m.Type {
		case lostIt:
			late, asked = nil, map[string]bool{}
		case backIt:
			asked = map[string]bool{}
			_ = c.send(Message{Type: "follow", Action: id})
			for name := range sinks {
				catchUp(name)
			}
			if stopping {
				late = time.After(gentle + 20*time.Second)
				_ = c.send(Message{Type: "cancel", Action: id})
			}
		case "started":
			if started != nil && m.Tool != nil {
				started(*m.Tool)
				started = nil
			}
		case "output":
			if s := sinks[m.Stream]; s != nil {
				s.add(m.Position, m.Data)
				if m.Position > s.size {
					catchUp(m.Stream) // some was missed while there was no connection
				}
			}
		case "fetched":
			s := sinks[m.Stream]
			if s == nil {
				continue
			}
			asked[m.Stream] = false
			s.add(m.Position, m.Data)
			if len(m.Data) == 0 && end != nil && m.Position == s.size && s.size < end.Output[m.Stream].Size {
				return settle(end, blocked, more, sinks) // there is no more
			}
			if len(m.Data) == pieceSize {
				catchUp(m.Stream)
			}
		case "blocked":
			blocked, more = m.Blocked, m.More
		case "error":
			if end != nil {
				return settle(end, blocked, more, sinks)
			}
			return End{}, &Error{m.Code, m.Text}
		case "status":
			return End{}, errors.New("the runner has already seen this action")
		case "ended":
			if m.End == nil {
				return End{}, errors.New("the runner sent no result")
			}
			end = m.End
		}
	}
}

// parting says why nothing more comes.
func (c *Client) parting() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed && c.dial != nil {
		return ErrLeft
	}
	return ErrGone
}

// behind names a stream that has not arrived in full.
func behind(sinks map[string]*sink, end *End) string {
	for name, s := range sinks {
		if s.err == nil && s.size < end.Output[name].Size {
			return name
		}
	}
	return ""
}

// settle compares what arrived with what the runner saved.
func settle(end *End, blocked []gateway.Blocked, more bool, sinks map[string]*sink) (End, error) {
	end.Blocked, end.MoreBlocked = blocked, more
	var err error
	for name, s := range sinks {
		if s.err != nil {
			err = errors.Join(err, s.err)
		} else if s.sums() != end.Output[name] {
			err = errors.Join(err, ErrIncomplete)
		}
	}
	return *end, err
}

// Fetch copies a whole stream again and checks it. Use it for one stream of an
// action at a time.
func (c *Client) Fetch(ctx context.Context, id, stream string, want Sums, w io.Writer) error {
	s := newSink(w)
	for s.size < want.Size {
		m, err := c.request(ctx, "fetched "+id, Message{Type: "fetch", Action: id, Stream: stream, Position: s.size})
		if err != nil {
			return err
		}
		if m.Type != "fetched" || len(m.Data) == 0 {
			return ErrIncomplete
		}
		s.add(m.Position, m.Data)
		if s.err != nil {
			return s.err
		}
	}
	if s.sums() != want {
		return ErrIncomplete
	}
	return nil
}

// Delete tells the runner that the output is safely saved.
func (c *Client) Delete(id string) error {
	return c.send(Message{Type: "delete", Action: id})
}

// Inventory lists the tools Rogue knows that the host has.
func (c *Client) Inventory(ctx context.Context) ([]Tool, error) {
	m, err := c.request(ctx, "inventory", Message{Type: "inventory"})
	return m.Tools, err
}

// Known lists what the runner has run for this workspace, or still runs.
func (c *Client) Known(ctx context.Context) ([]Finished, error) {
	m, err := c.request(ctx, "status", Message{Type: "status"})
	return m.Known, err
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
	if at < s.size && at >= 0 && at+int64(len(data)) > s.size {
		data, at = data[s.size-at:], s.size // the first part is here already
	}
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
