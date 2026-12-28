package apptest

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/runner"
)

// Host is a made-up tools host. Its tools go on when Rogue leaves.
type Host struct {
	Key    hosts.Key
	Report hosts.Report
	Login  Login // of ssh
	Sudo   Login
	Err    error
	VPN    *Tunnel

	w         *World
	mu        sync.Mutex
	up        bool // the runner is there
	tools     map[string]*hostTool
	links     []*hostLink
	Confirmed []string
	Installed int
}

type hostTool struct {
	out  string
	done chan struct{}
	end  runner.End
	once sync.Once
}

func (t *hostTool) finish(reason string) {
	t.once.Do(func() { t.end = runner.End{Reason: reason}; close(t.done) })
}

// ErrUnreachable is what a host that is switched off answers.
var ErrUnreachable = hosts.ErrUnreachable

// theirs is the runner that came with this made-up Rogue.
const theirs = "aaaa"

// Host makes a tools host that can be reached by any name.
func (w *World) Host() *Host {
	h := &Host{w: w, VPN: &Tunnel{}, tools: map[string]*hostTool{}, Key: hosts.Key{Fingerprint: "SHA256:7hQ2mZbXw1nTq0Vt5sLkE8rYpGd3uJcFo6iNaBvX9kT", Kind: "ED25519"},
		Report: hosts.Report{System: "Linux", Kernel: "6.8.0", Arch: "amd64", User: "kali", Sudo: true, Tools: []string{"nmap", "ffuf", "nuclei", "whatweb"},
			Address: "203.0.113.24", Encrypted: "unknown"}}
	w.App.Reach = func(host hosts.Host) (app.HostLink, error) { return &hostLink{h: h, host: host}, nil }
	w.App.Program = func(string) (hosts.Program, error) { return hosts.Program{Path: "/none", SHA256: theirs}, nil }
	return h
}

// Ready says that the runner is installed already.
func (h *Host) Ready() { h.Report.Installed, h.Report.Messages = theirs, runner.Version }

// SignIns counts the connections to it so far.
func (h *Host) SignIns() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.links)
}

// Lose breaks the connection, and Return brings it back.
func (h *Host) Lose() { h.change(false) }

// Return brings the connection back.
func (h *Host) Return() { h.change(true) }

func (h *Host) change(up bool) {
	h.mu.Lock()
	links := append([]*hostLink(nil), h.links...)
	h.mu.Unlock()
	for _, l := range links {
		l.mu.Lock()
		l.up = up
		l.mu.Unlock()
		l.changed(up)
	}
}

// Finish lets every tool on the host end.
func (h *Host) Finish() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, t := range h.tools {
		t.finish(runner.Exited)
	}
}

// hostLink is one connection. It is the link and the runner in one.
type hostLink struct {
	fake
	*Tunnel
	h       *Host
	host    hosts.Host
	changed func(bool)
	mu      sync.Mutex
	up      bool
	over    chan struct{}
	once    sync.Once
}

func (l *hostLink) ReadKey(context.Context, *hosts.Terminal) (hosts.Key, error) {
	return l.h.Key, l.h.Err
}
func (l *hostLink) Confirm(k hosts.Key) error {
	l.h.Confirmed = append(l.h.Confirmed, k.Fingerprint)
	l.h.Key.Known, l.h.Key.Changed = true, false
	return nil
}
func (l *hostLink) Forget() error { return nil }
func (l *hostLink) SignIn(ctx context.Context, t *hosts.Terminal) error {
	if l.h.Err != nil {
		return l.h.Err
	}
	return l.h.Login.let(ctx, t, askpass.Question{Program: "ssh", Host: l.host.Name, Why: "Rogue signs in to " + l.host.Name}, hosts.ErrSignIn)
}
func (l *hostLink) sudo(ctx context.Context, t *hosts.Terminal, why string) error {
	return l.h.Sudo.let(ctx, t, askpass.Question{Program: "sudo", Host: l.host.Name, Why: why}, errors.New("the tools host could not do that. It said: sudo: 3 incorrect password attempts"))
}
func (l *hostLink) Look(context.Context) (hosts.Report, error) { return l.h.Report, l.h.Err }
func (l *hostLink) Install(ctx context.Context, t *hosts.Terminal, _ hosts.Program) error {
	if err := l.sudo(ctx, t, "Rogue puts its runner in /opt/rogue"); err != nil {
		return err
	}
	l.h.Installed++
	l.h.Ready()
	return nil
}
func (l *hostLink) Docker(ctx context.Context, args ...string) (string, error) {
	return l.h.w.Docker.Run(ctx, args...)
}
func (l *hostLink) Start(ctx context.Context, t *hosts.Terminal, _ string) error {
	if err := l.sudo(ctx, t, "Rogue starts each tool as its own user"); err != nil {
		return err
	}
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	l.h.up = true
	return nil
}
func (l *hostLink) Join(_ context.Context, _ string, changed func(bool)) (engine.RemoteRunner, error) {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	if !l.h.up {
		return nil, runner.ErrNone
	}
	r := &hostLink{Tunnel: l.h.VPN, fake: fake{l.h.w, make(chan struct{})}, h: l.h, changed: changed, up: true, over: make(chan struct{})}
	l.h.links = append(l.h.links, r)
	return r, nil
}

func (l *hostLink) Close() error {
	if l.over != nil {
		l.once.Do(func() { close(l.over); close(l.gone) })
		l.mu.Lock()
		l.up = false
		l.mu.Unlock()
	}
	return nil
}
func (l *hostLink) Gateway() (bool, string) { return true, "" }
func (l *hostLink) Up() bool                { l.mu.Lock(); defer l.mu.Unlock(); return l.up }
func (l *hostLink) Trouble() error {
	if l.Up() {
		return nil
	}
	return errors.New("the host cannot be reached")
}
func (l *hostLink) Addresses() []netip.Addr { return nil }

func (l *hostLink) Known(context.Context) (out []runner.Finished, err error) {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	for id, t := range l.h.tools {
		f := runner.Finished{Action: id}
		select {
		case <-t.done:
			f.End = &t.end
		default:
		}
		out = append(out, f)
	}
	return out, nil
}

func (l *hostLink) Delete(id string) error {
	l.h.mu.Lock()
	defer l.h.mu.Unlock()
	delete(l.h.tools, id)
	return nil
}

func (l *hostLink) Run(ctx context.Context, id string, st runner.Start, stdout, stderr io.Writer, started func(runner.Tool)) (runner.End, error) {
	if started == nil {
		return l.fake.Run(ctx, id, st, stdout, stderr, started)
	}
	text, hold := l.h.w.answer(st)
	t := &hostTool{out: text, done: make(chan struct{})}
	if !hold {
		t.finish(runner.Exited)
	}
	l.h.mu.Lock()
	l.h.tools[id] = t
	l.h.mu.Unlock()
	return l.Resume(ctx, id, stdout, stderr, started)
}

func (l *hostLink) Resume(ctx context.Context, id string, stdout, _ io.Writer, started func(runner.Tool)) (runner.End, error) {
	l.h.mu.Lock()
	t := l.h.tools[id]
	l.h.mu.Unlock()
	started(runner.Tool{Name: "nmap", Path: "/usr/bin/nmap"})
	select {
	case <-t.done:
	case <-l.over:
		return runner.End{}, runner.ErrLeft
	case <-ctx.Done():
		t.finish(runner.Cancelled)
	}
	for !l.Up() { // the result waits for the connection
		select {
		case <-l.over:
			return runner.End{}, runner.ErrLeft
		case <-time.After(time.Second):
		}
	}
	_, _ = io.WriteString(stdout, t.out)
	return t.end, nil
}
