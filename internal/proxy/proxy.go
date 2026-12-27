package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// To is where a connection goes. With a name, Addr is empty until it is known
// which address the name led to.
type To struct {
	Host string
	Addr netip.Addr
	Port uint16
}

func (t To) String() string {
	host := t.Host
	if host == "" {
		host = t.Addr.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(t.Port)))
}

// same ignores the address that a name led to.
func (t To) same(o To) bool {
	return t.Port == o.Port && t.Host == o.Host && (t.Host != "" || t.Addr == o.Addr)
}

// Report says what became of a connection.
type Report struct {
	To      To
	Problem error // why it failed, or nil
	Refused bool  // Rogue refused it, because of the scope
}

// Options are what the proxy needs from the workspace.
type Options struct {
	Listen func() (net.Listener, error) // tests use their own
	// Check says why a connection may not be made, or nil. It is asked before the
	// connection, and again once it is known which address a name led to.
	Check func(ctx context.Context, to To) error
	// Report hears about every connection. It must not wait for the proxy.
	Report func(Report)
}

// Proxy takes connections on this computer, from whoever knows its login. It
// never makes one itself: without a way to the tools host, all are refused.
type Proxy struct {
	opts       Options
	ln         net.Listener
	user, word string
	slots      chan struct{}
	wg         sync.WaitGroup
	ctx        context.Context // ends with Close
	stop       context.CancelFunc

	mu       sync.Mutex
	closed   bool
	way      *mux
	end      func() // ends that way
	passing  map[*passing]bool
	knocking map[net.Conn]bool
	watches  map[*Watch]bool
}

// passing is one open connection.
type passing struct {
	to  To
	end func()
}

// Listen starts the proxy at a random port of this computer, with a random
// login. Nothing passes until Use.
func Listen(o Options) (*Proxy, error) {
	listen := o.Listen
	if listen == nil {
		listen = func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
	}
	ln, err := listen()
	if err != nil {
		return nil, err
	}
	p := &Proxy{opts: o, ln: ln, user: "rogue-" + rand.Text()[:8], word: rand.Text(), slots: make(chan struct{}, maxStreams),
		passing: map[*passing]bool{}, knocking: map[net.Conn]bool{}, watches: map[*Watch]bool{}}
	p.ctx, p.stop = context.WithCancel(context.Background())
	p.wg.Go(p.accept)
	return p, nil
}

// Address is where the proxy listens.
func (p *Proxy) Address() netip.AddrPort {
	a := p.ln.Addr().(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// Login is what a program must say to use it.
func (p *Proxy) Login() (user, password string) { return p.user, p.word }

func (p *Proxy) accept() {
	for {
		c, err := p.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case p.slots <- struct{}{}:
		default:
			_ = c.Close() // full
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = c.Close()
			return
		}
		p.knocking[c] = true
		p.wg.Go(func() {
			defer func() { <-p.slots }()
			p.serve(c)
			_ = c.Close()
			p.mu.Lock()
			defer p.mu.Unlock()
			delete(p.knocking, c)
		})
		p.mu.Unlock()
	}
}

// Use sends everything from now on through a connection to the helper. What was
// open before is closed: a connection is never resumed.
func (p *Proxy) Use(way io.ReadWriteCloser) {
	m := newMux(way)
	p.Drop()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = way.Close()
		return
	}
	p.way, p.end = m, func() { _ = way.Close() }
	p.wg.Go(func() {
		_ = m.run(way)
		_ = way.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.way == m {
			p.way, p.end = nil, nil
		}
	})
}

// Drop closes every connection, and refuses new ones until Use.
func (p *Proxy) Drop() {
	p.mu.Lock()
	m, end := p.way, p.end
	p.way, p.end = nil, nil
	p.mu.Unlock()
	if m != nil {
		m.fail(errReset)
		end()
	}
}

// Up reports whether there is a way to the tools host.
func (p *Proxy) Up() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.way != nil
}

// Review checks every open connection again, and closes those that may not go on.
func (p *Proxy) Review(check func(To) error) (closed int) {
	p.mu.Lock()
	var all []*passing
	for x := range p.passing {
		all = append(all, x)
	}
	p.mu.Unlock()
	for _, x := range all {
		if check(x.to) != nil {
			x.end()
			closed++
		}
	}
	return closed
}

// Open is how many connections are open.
func (p *Proxy) Open() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.passing)
}

// Close stops listening and closes every connection.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	p.stop()
	for c := range p.knocking {
		_ = c.Close()
	}
	p.mu.Unlock()
	_ = p.ln.Close()
	p.Drop()
	p.wg.Wait()
}

// Watch notices whether anything arrives here for one destination.
type Watch struct {
	p    *Proxy
	to   To
	seen chan struct{}
	once sync.Once
}

// Watch looks out for a destination: a new connection, also one that is refused,
// or something sent on one that was open before.
func (p *Proxy) Watch(to To) *Watch {
	w := &Watch{p: p, to: to, seen: make(chan struct{})}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.watches[w] = true
	return w
}

// Seen is closed once something arrived.
func (w *Watch) Seen() <-chan struct{} { return w.seen }

// Stop ends the watch.
func (w *Watch) Stop() {
	w.p.mu.Lock()
	defer w.p.mu.Unlock()
	delete(w.p.watches, w)
}

func (p *Proxy) saw(to To) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for w := range p.watches {
		if w.to.same(to) {
			w.once.Do(func() { close(w.seen) })
		}
	}
}
