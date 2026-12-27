package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/servers"
)

// missedTime is how long a request that Burp says it sent may take to show up at
// the traffic proxy. It must have been there before the answer came, so this is
// only for a slow computer.
const missedTime = 2 * time.Second

// Missed is the reason of a call whose request did not pass through the traffic
// proxy. The agent stops on it.
const Missed = "Burp sent this request, and it did not pass through Rogue's traffic proxy. Someone changed Burp's network settings, so Burp is switched off in this workspace. " +
	"Look at Network, Connections in Burp before you switch it on again"

// guided is what a link knows about a server that must use the traffic proxy.
type guided struct {
	hold   *burp.Hold
	at     netip.AddrPort // the proxy it was pointed at. Zero if it was not
	unread bool           // the server does not show whether the password is right
}

// guide makes sure that everything a server sends takes the traffic proxy. The
// caller holds l.mu. Without the gateway the server can be used for reading only,
// and stays as it is.
func (e *Engine) guide(ctx context.Context, l *serverLink, s servers.Server, now []mcp.Tool) error {
	if l.hold == nil {
		h, err := e.opts.Servers.Hold(s, "the workspace "+e.c.Name())
		if err != nil {
			return err
		}
		l.hold = h
	}
	if on, _ := e.Gateway(); !on {
		return nil
	}
	p, err := e.listen()
	if err != nil {
		return err
	}
	if l.at == p.Address() {
		return nil
	}
	for _, level := range burp.Levels {
		read, change := level.Tools()
		for _, name := range []string{read, change} {
			if !slices.ContainsFunc(now, func(t mcp.Tool) bool { return t.Name == name }) {
				return fmt.Errorf("it does not offer the tool %s, which Rogue needs to point it at the traffic proxy", name)
			}
		}
	}
	user, word := p.Login()
	unread, err := l.hold.Point(ctx, l.session, burp.Way{Host: p.Address().Addr().String(), Port: int(p.Address().Port()), User: user, Password: word})
	if err != nil {
		return err
	}
	l.state.Lock()
	l.at, l.unread = p.Address(), unread
	l.state.Unlock()
	return nil
}

// mayReach says why a server may not send anything to a target now, or nil. It
// asks nobody.
func (e *Engine) mayReach(s servers.Server) error {
	if !s.UsesProxy() {
		return nil
	}
	if on, why := e.Gateway(); !on {
		return errors.New(s.Name + " can only be read here. To send anything it needs the network gateway, which is not on: " + why + ". Add a Linux tools host in Settings, Tools hosts")
	}
	e.linking.Lock()
	l := e.links[s.ID]
	e.linking.Unlock()
	e.traffic.mu.Lock()
	p := e.traffic.proxy
	e.traffic.mu.Unlock()
	if l != nil && p != nil {
		l.state.Lock()
		defer l.state.Unlock()
		if l.up && l.at == p.Address() {
			return nil
		}
	}
	return errors.New(s.Name + " is not pointed at Rogue's traffic proxy, so it can only be read")
}

// wholeSite adds what the traffic proxy will say. It sees no pages, so it treats
// a website as one.
func wholeSite(sc scope.Context, t scope.Target, page scope.Decision) scope.Decision {
	t.Path, t.AvoidsPages = "", false
	d := sc.Check(t)
	if d.Verdict == scope.Refused || d.Verdict > page.Verdict {
		return scope.Decision{Verdict: scope.Refused, Reason: "Burp is not used for a website with pages that may not be tested, because Rogue's firewall sees no pages. " + d.Reason}
	}
	return page
}

// send makes a call. One that reaches a target through the traffic proxy is
// watched: missed is true if it went another way.
func (e *Engine) send(ctx context.Context, c *readCall, risk action.Risk) (r mcp.Result, missed bool, err error) {
	if !c.server.UsesProxy() || risk == action.Passive {
		r, err = c.session.Call(ctx, c.tool.Name, c.input)
		return r, false, err
	}
	p, err := e.openProxy(ctx)
	if err != nil {
		return r, false, notSent{err}
	}
	if err := e.mayReach(c.server); err != nil {
		return r, false, notSent{err}
	}
	if !c.server.Sends(c.tool.Name) || c.target == nil {
		r, err = c.session.Call(ctx, c.tool.Name, c.input)
		return r, false, err
	}
	to := proxy.To{Host: c.target.Host, Port: c.target.Ports[0]}
	if to.Host == "" {
		one, _ := c.target.Addrs.(scope.Range)
		to.Addr = one.First
	}
	w := p.Watch(to)
	defer w.Stop()
	r, err = c.session.Call(ctx, c.tool.Name, c.input)
	if err != nil || r.Failed || burp.Denied(r.Text) {
		return r, false, err // nothing says that it was sent
	}
	select {
	case <-w.Seen():
		return r, false, nil
	case <-time.After(missedTime):
		return r, true, nil
	}
}

// notSent is why a call did not start.
type notSent struct{ error }

// loseBurp switches a server off after a request that went another way.
func (e *Engine) loseBurp(s servers.Server) {
	if err := e.useServer(context.Background(), "rogue", s.ID, false); err != nil {
		e.emit(Event{Note: err.Error()})
	}
	e.emit(Event{Note: Missed})
}
