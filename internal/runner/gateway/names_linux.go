package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/scope"
)

// maxFound limits what one action can make Rogue remember.
const maxFound = 1000

// namesProcess is the runner's side of the name server.
type namesProcess struct {
	in   io.WriteCloser
	acks chan struct{} // closed when the process is gone
	gone chan struct{}

	mu    sync.Mutex
	found map[netip.Addr][]Found // by the tool's address
	asked map[string][]chan report
}

// StartNames starts the name server for tools, as a user of its own who sees
// only an empty folder. If it ends, the gateway counts as lost.
func (g *Gateway) StartNames(uid uint32, empty string) error {
	if uid == 0 {
		return errors.New("the name server must not run as root")
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	// The process listens in the router's network, where tools can reach it,
	// and asks from the host's.
	if err := inside(g.router, func() error {
		udp, err := net.ListenPacket("udp4", ":53")
		if err != nil {
			return err
		}
		defer udp.Close()
		tcp, err := net.Listen("tcp4", ":53")
		if err != nil {
			return err
		}
		defer tcp.Close()
		for _, c := range []any{udp, tcp} {
			f, err := c.(interface{ File() (*os.File, error) }).File()
			if err != nil {
				return err
			}
			files = append(files, f)
		}
		return nil
	}); err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe", "runner", "names", strconv.FormatUint(uint64(uid), 10), empty)
	// And, for a VPN with name servers of its own, from the router's.
	router, err := unix.FcntlInt(uintptr(g.router), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	files = append(files, os.NewFile(uintptr(router), "router"))
	cmd.Env, cmd.Dir, cmd.ExtraFiles = []string{}, "/", files
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := inside(g.host.ns, func() error {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return err
		}
		return cmd.Start()
	}); err != nil {
		return err
	}
	p := &namesProcess{in: in, acks: make(chan struct{}), gone: make(chan struct{}), found: map[netip.Addr][]Found{}, asked: map[string][]chan report{}}
	go func() {
		p.read(out)
		_ = in.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		close(p.gone)
		g.lose()
	}()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, c := range g.actions {
		p.found[c.far4.Addr()] = nil
	}
	g.names = p
	return g.tellNames()
}

// read collects what the process reports. What it says is not trusted.
func (p *namesProcess) read(out io.Reader) {
	defer close(p.acks)
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 1<<16)
	for lines.Scan() {
		var r report
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			return
		}
		if r.Asked != "" {
			p.mu.Lock()
			for _, ch := range p.asked[r.Asked] {
				ch <- r // it has room
			}
			delete(p.asked, r.Asked)
			p.mu.Unlock()
			continue
		}
		if !r.From.IsValid() {
			p.acks <- struct{}{}
			continue
		}
		p.mu.Lock()
		if have, known := p.found[r.From]; known {
			for _, f := range r.Found {
				if f.Address.IsValid() && len(have) < maxFound && !slices.Contains(have, f) {
					have = append(have, f)
				}
			}
			p.found[r.From] = have
		}
		p.mu.Unlock()
	}
}

// tellNames says which names tools may look up, and waits until that holds. The
// host's name servers are read again each time, because they change with its
// network. The caller holds g.mu.
func (g *Gateway) tellNames() error {
	if g.names == nil {
		return nil
	}
	text, err := os.ReadFile(g.resolv)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	order := namesOrder{Servers: nameServers(string(text), g.allowed.Block), Names: g.allowed.Names}
	if g.tunnel != nil && len(g.tunnel.Names) > 0 {
		order.Tunnel, order.Servers = true, nil
		for _, a := range g.tunnel.Names {
			if !slices.ContainsFunc(g.allowed.Block, func(b scope.Range) bool { return b.Contains(a) }) {
				order.Servers = append(order.Servers, net.JoinHostPort(a.String(), "53"))
			}
		}
	}
	line, err := json.Marshal(order)
	if err != nil {
		return err
	}
	if _, err := g.names.in.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("the name server for tools: %w", err)
	}
	select {
	case _, ok := <-g.names.acks:
		if ok {
			return nil
		}
		return errors.New("the name server for tools stopped")
	case <-time.After(10 * time.Second):
		return errors.New("the name server for tools does not answer")
	}
}

// LookUp asks the name servers in force for the addresses of a name.
func (g *Gateway) LookUp(ctx context.Context, name string) (scope.Lookup, error) {
	g.mu.Lock()
	p := g.names
	if p == nil || g.closed {
		g.mu.Unlock()
		return scope.Lookup{}, errClosed
	}
	ch := make(chan report, 1)
	p.mu.Lock()
	first := len(p.asked[name]) == 0
	p.asked[name] = append(p.asked[name], ch)
	p.mu.Unlock()
	var err error
	if first {
		var line []byte
		if line, err = json.Marshal(namesOrder{Ask: name}); err == nil {
			_, err = p.in.Write(append(line, '\n'))
		}
	}
	g.mu.Unlock()
	if err != nil {
		return scope.Lookup{}, err
	}
	select {
	case r := <-ch:
		if r.Problem != "" {
			return scope.Lookup{}, errors.New(r.Problem)
		}
		l := scope.Lookup{Alias: r.Alias}
		for _, f := range r.Found {
			if f.Address.IsValid() && !slices.Contains(l.Addrs, f.Address) {
				l.Addrs = append(l.Addrs, f.Address)
			}
		}
		slices.SortFunc(l.Addrs, netip.Addr.Compare)
		return l, nil
	case <-p.gone:
		return scope.Lookup{}, errors.New("the name server for tools stopped")
	case <-ctx.Done():
		return scope.Lookup{}, ctx.Err()
	}
}

// NameServer is where the action's tool looks up names.
func (n *Namespace) NameServer() netip.Addr { return n.server }

// Found lists the addresses that names led to so far.
func (n *Namespace) Found() []Found {
	n.g.mu.Lock()
	defer n.g.mu.Unlock()
	p := n.g.names
	if p == nil || n.g.closed {
		return nil
	}
	// Everything reported before the answer to this has arrived by then.
	_ = n.g.tellNames()
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.found[n.Addr4])
}

// NamesProcess is the main function of the name server's process, which
// StartNames starts as root. It gives up every right before it reads anything.
func NamesProcess(uid, empty string) error {
	id, err := strconv.ParseUint(uid, 10, 31)
	if err != nil || id == 0 || os.Geteuid() != 0 {
		return errors.New("this is started by the runner")
	}
	through, err := dialIn(5)
	if err != nil {
		return err
	}
	if err := errors.Join(syscall.Chroot(empty), os.Chdir("/")); err != nil {
		return err
	}
	// Leaving root also drops every capability.
	if err := errors.Join(syscall.Setgroups(nil), syscall.Setgid(int(id)), syscall.Setuid(int(id))); err != nil {
		return err
	}
	udp, err := net.FilePacketConn(os.NewFile(3, "udp"))
	if err != nil {
		return err
	}
	tcp, err := net.FileListener(os.NewFile(4, "tcp"))
	if err != nil {
		return err
	}
	return ServeNames(os.Stdin, os.Stdout, udp, tcp, through)
}

// dialIn keeps a few threads in another network, which connect from there. It
// must be called while this process may still change its network.
func dialIn(fd int) (dialer, error) {
	type job struct {
		ctx             context.Context
		network, server string
		done            chan<- dialed
	}
	jobs, ready := make(chan job), make(chan error)
	for range tunnelDials {
		go func() {
			runtime.LockOSThread() // never unlocked
			err := netns.Set(netns.NsHandle(fd))
			ready <- err
			if err != nil {
				return
			}
			for j := range jobs {
				// One address, so the socket is made on this thread.
				c, err := (&net.Dialer{}).DialContext(j.ctx, j.network, j.server)
				j.done <- dialed{c, err}
			}
		}()
	}
	var errs []error
	for range tunnelDials {
		errs = append(errs, <-ready)
	}
	return func(ctx context.Context, network, server string) (net.Conn, error) {
		done := make(chan dialed, 1)
		select {
		case jobs <- job{ctx, network, server, done}:
			d := <-done
			return d.c, d.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}, errors.Join(append(errs, unix.Close(fd))...)
}

const tunnelDials = 8 // at once

type dialed struct {
	c   net.Conn
	err error
}
