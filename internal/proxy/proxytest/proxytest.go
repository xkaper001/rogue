// Package proxytest is a made-up tools host for the traffic proxy, for tests.
package proxytest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner"
)

// Helper is the part of a made-up runner that carries the traffic proxy. It
// reaches an echo, whatever it was asked for, and never a network.
type Helper struct {
	mu      sync.Mutex
	starts  []runner.Start
	ways    []*Way
	dialled []string
	refuse  []error           // what the next starts answer
	names   map[string]string // where names lead on the tools host
}

// Way is one connection to it.
type Way struct {
	io.Reader
	io.Writer
	once sync.Once
	done chan struct{}
	stop func()
	end  runner.End
	err  error
}

// Finish ends the helper.
func (w *Way) Finish(end runner.End, err error) {
	w.once.Do(func() { w.end, w.err = end, err; w.stop(); close(w.done) })
}

// Close, Done and End are those of a runner.Way.
func (w *Way) Close() error             { w.Finish(runner.End{Reason: runner.Cancelled}, nil); return nil }
func (w *Way) Done() <-chan struct{}    { return w.done }
func (w *Way) End() (runner.End, error) { return w.end, w.err }

// landed says where a connection arrived.
type landed struct {
	net.Conn
	at netip.AddrPort
}

func (l landed) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(l.at) }

func (f *Helper) dial(_ context.Context, host string, port uint16) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dialled = append(f.dialled, net.JoinHostPort(host, "")+itoa(port))
	at, err := netip.ParseAddr(host)
	if err != nil {
		if at, err = netip.ParseAddr(f.names[host]); err != nil {
			return nil, errors.New("no such name")
		}
	}
	near, far := net.Pipe()
	go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
	return landed{near, netip.AddrPortFrom(at, port)}, nil
}

func itoa(n uint16) string { return netip.AddrPortFrom(netip.IPv4Unspecified(), n).String()[8:] }

// Proxy starts a helper.
func (f *Helper) Proxy(_ context.Context, id string, st runner.Start) (runner.Way, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(id, "proxy-") {
		return nil, errors.New("a strange number")
	}
	f.starts = append(f.starts, st)
	if len(f.refuse) > 0 {
		err := f.refuse[0]
		f.refuse = f.refuse[1:]
		return nil, err
	}
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	w := &Way{Reader: r1, Writer: w2, done: make(chan struct{})}
	w.stop = func() { _ = r1.Close(); _ = w1.Close(); _ = r2.Close(); _ = w2.Close() }
	go func() { _ = proxy.Help(r2, w1, f.dial); w.Finish(runner.End{Reason: runner.Exited}, nil) }()
	f.ways = append(f.ways, w)
	return w, nil
}

// Last is the newest connection.
func (f *Helper) Last() *Way {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ways[len(f.ways)-1]
}

// Count is how often a helper was started, or refused.
func (f *Helper) Count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.starts) }

// Went lists where it connected.
func (f *Helper) Went() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.dialled) }

// Starts lists what each start asked for.
func (f *Helper) Starts() []runner.Start {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.starts)
}

// Refusing makes the next starts answer these errors.
func (f *Helper) Refusing(errs ...error) { f.mu.Lock(); defer f.mu.Unlock(); f.refuse = errs }

// Leads says where a name leads on the tools host.
func (f *Helper) Leads(name, address string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.names == nil {
		f.names = map[string]string{}
	}
	f.names[name] = address
}
