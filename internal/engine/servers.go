package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/servers"
)

// Servers is the operator's list of MCP servers, and the way to them.
type Servers interface {
	List() ([]servers.Server, error)
	// Learn saves which tools a server has now. New and changed ones are off.
	Learn(id string, now []mcp.Tool) (servers.Server, error)
	Dial(ctx context.Context, s servers.Server) (Session, error)
	// Hold makes this workspace the only one that uses a server with one set of
	// settings for everything it sends. who is what the others are told.
	Hold(s servers.Server, who string) (*burp.Hold, error)
}

// Session is a connection to a server. See package mcp.
type Session interface {
	Tools(ctx context.Context) ([]mcp.Tool, []mcp.Odd, error)
	Call(ctx context.Context, tool string, input json.RawMessage) (mcp.Result, error)
	Gone() <-chan struct{}
	Close()
}

// ServersSetting is the workspace's setting that lists the servers it uses. In a
// new workspace there are none.
const ServersSetting = "mcp_servers"

// serverLink is the connection to one server.
type serverLink struct {
	mu      sync.Mutex // held while it connects or asks for the tools
	session Session
	where   string        // the server it was made for, which the operator may change
	over    chan struct{} // closed with the session. nil until somebody watches it

	state   sync.Mutex
	problem string
	up      bool
	guided
}

func (l *serverLink) say(up bool, problem string) {
	l.state.Lock()
	defer l.state.Unlock()
	l.up, l.problem = up, problem
}

// ServerState is how a server is doing in this workspace.
type ServerState struct {
	On        bool
	Connected bool
	Problem   string // why the last attempt failed
	ReadOnly  string // why it can only be read here, if it uses the traffic proxy
	Unread    bool   // it does not show the password of the proxy, so nobody can tell whether it is right
}

// ServersOn lists the IDs of the servers this workspace uses.
func (e *Engine) ServersOn(ctx context.Context) (ids []string, err error) {
	text, err := e.c.Setting(ctx, ServersSetting)
	if err != nil || text == "" {
		return nil, err
	}
	if err := json.Unmarshal([]byte(text), &ids); err != nil {
		return nil, fmt.Errorf("the servers of this workspace: %w", err)
	}
	return ids, nil
}

// ServersInUse lists the servers that are on here. It contacts none of them.
func (e *Engine) ServersInUse(ctx context.Context) (out []servers.Server, err error) {
	ids, err := e.ServersOn(ctx)
	for _, id := range ids {
		if s, err := e.server(id); err == nil { // or it was removed
			out = append(out, s)
		}
	}
	return out, err
}

// UseServer switches a server on or off for this workspace. Only the operator
// does this. Off ends the connection and what still ran there.
func (e *Engine) UseServer(ctx context.Context, id string, on bool) error {
	return e.useServer(ctx, string(operator), id, on)
}

func (e *Engine) useServer(ctx context.Context, by, id string, on bool) error {
	ids, err := e.ServersOn(ctx)
	if err != nil {
		return err
	}
	ids = slices.DeleteFunc(ids, func(x string) bool { return x == id })
	if on {
		if _, err := e.server(id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	if err := e.c.SetSetting(ctx, by, ServersSetting, string(b)); err != nil {
		return err
	}
	if !on {
		e.endCalls(id)
		e.unlink(id)
		left, err := e.ServersInUse(ctx)
		if err != nil || !slices.ContainsFunc(left, servers.Server.UsesProxy) {
			e.closeProxy()
		}
	}
	e.emit(Event{})
	return nil
}

var errServerOff = errors.New("the operator switched this server off")

// endCalls stops what runs or waits at a server.
func (e *Engine) endCalls(id string) {
	e.mu.Lock()
	var waiting []int64
	for _, j := range e.jobs {
		switch {
		case !j.call || j.ask.Call.Server != id:
		case j.running:
			j.cancel(errServerOff)
		default:
			waiting = append(waiting, j.id)
		}
	}
	e.mu.Unlock()
	slices.Sort(waiting)
	for _, id := range waiting {
		_ = e.drop(context.Background(), id, casefile.StateCancelled, errServerOff.Error())
	}
}

// ServerState reports how a server is doing. It asks nobody.
func (e *Engine) ServerState(ctx context.Context, id string) (ServerState, error) {
	ids, err := e.ServersOn(ctx)
	st := ServerState{On: slices.Contains(ids, id)}
	e.linking.Lock()
	l := e.links[id]
	e.linking.Unlock()
	if l != nil {
		l.state.Lock()
		st.Connected, st.Problem, st.Unread = l.up, l.problem, l.unread
		l.state.Unlock()
	}
	if st.Connected {
		if s, err := e.server(id); err == nil {
			if err := e.mayReach(s); err != nil {
				st.ReadOnly = err.Error()
			}
		}
	}
	return st, err
}

func (e *Engine) server(id string) (servers.Server, error) {
	if e.opts.Servers == nil {
		return servers.Server{}, errors.New("this program cannot reach MCP servers")
	}
	list, err := e.opts.Servers.List()
	if err != nil {
		return servers.Server{}, err
	}
	i := slices.IndexFunc(list, func(s servers.Server) bool { return s.ID == id })
	if i < 0 {
		return servers.Server{}, errors.New("this server is not in your list any more")
	}
	return list[i], nil
}

// linkTo connects to a server that is on, unless there is a connection, and asks
// which tools it has now. It asks every time, because a tool may have changed.
func (e *Engine) linkTo(ctx context.Context, id string) (Session, servers.Server, []mcp.Tool, error) {
	none := func(err error) (Session, servers.Server, []mcp.Tool, error) { return nil, servers.Server{}, nil, err }
	s, err := e.server(id)
	if err != nil {
		return none(err)
	}
	e.linking.Lock()
	l := e.links[id]
	if l == nil {
		l = &serverLink{}
		e.links[id] = l
	}
	e.linking.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if ids, err := e.ServersOn(ctx); err != nil || !slices.Contains(ids, id) { // also if it was switched off just now
		return none(errors.Join(err, fmt.Errorf("%s is off in this workspace", s.Name)))
	}
	if err := l.dial(ctx, e.opts.Servers, s); err != nil {
		l.say(false, err.Error())
		return none(unreachable(s))
	}
	now, _, err := l.session.Tools(ctx)
	if err != nil {
		if ctx.Err() == nil {
			l.drop()
			l.say(false, err.Error())
		}
		return none(errors.Join(ctx.Err(), unreachable(s)))
	}
	if s.UsesProxy() {
		if err := e.guide(ctx, l, s, now); err != nil {
			l.drop()
			if ctx.Err() != nil {
				return none(ctx.Err())
			}
			l.say(false, err.Error())
			return none(fmt.Errorf("%s is not connected: %w", s.Name, err))
		}
	}
	l.say(true, "")
	if l.over == nil {
		l.over = make(chan struct{})
		was, over := l.session, l.over
		e.background(func() { e.notice(l, was, over) })
	}
	s, err = e.opts.Servers.Learn(id, now)
	return l.session, s, now, err
}

// notice waits until a server ends its connection, so that no screen calls it
// connected after that. The next use connects again.
func (e *Engine) notice(l *serverLink, was Session, over chan struct{}) {
	select {
	case <-was.Gone():
	case <-over:
		return
	case <-e.ctx.Done():
		return
	}
	l.mu.Lock()
	if l.over == over {
		l.drop()
		l.say(false, "it ended the connection")
	}
	l.mu.Unlock()
	e.emit(Event{})
}

// unreachable leaves out the words of the server, because this can end up in the
// log. The page of the server shows them.
func unreachable(s servers.Server) error {
	return fmt.Errorf("%s does not answer as it should. Its page in Settings, MCP servers, says why", s.Name)
}

// dial connects. The caller holds l.mu.
func (l *serverLink) dial(ctx context.Context, by Servers, s servers.Server) error {
	where := fmt.Sprintf("%q %q %q", s.Address, s.Command, s.TokenID)
	if l.session != nil {
		select {
		case <-l.session.Gone():
		default:
			if l.where == where {
				return nil
			}
		}
		l.drop()
	}
	var err error
	if l.session, err = by.Dial(ctx, s); err != nil {
		l.session = nil
		return err
	}
	l.where = where
	return nil
}

func (l *serverLink) drop() {
	if l.session != nil {
		l.session.Close()
		l.session = nil
		if l.over != nil {
			close(l.over)
			l.over = nil
		}
		l.state.Lock()
		l.at, l.unread = netip.AddrPort{}, false // the next one is checked again
		l.state.Unlock()
	}
}

func (e *Engine) unlink(id string) {
	e.linking.Lock()
	l := e.links[id]
	delete(e.links, id)
	e.linking.Unlock()
	if l != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.drop()
		l.say(false, "")
		if l.hold != nil {
			_ = l.hold.Close()
			l.hold = nil
		}
	}
}

// hangUp ends the connections to all servers.
func (e *Engine) hangUp() {
	e.linking.Lock()
	var ids []string
	for id := range e.links {
		ids = append(ids, id)
	}
	e.linking.Unlock()
	for _, id := range ids {
		e.unlink(id)
	}
}

// ServerTools is what the agent may use of one server.
type ServerTools struct {
	servers.Server
	Problem string // why there are none
	Allowed []mcp.Tool
}

// ServerTools lists the allowed tools of the servers that are on. The words in
// it are the servers' own.
func (e *Engine) ServerTools(ctx context.Context) ([]ServerTools, error) {
	list, err := e.ServersInUse(ctx)
	if err != nil {
		return nil, err
	}
	var out []ServerTools
	for _, s := range list {
		x := ServerTools{Server: s}
		if _, s, now, err := e.linkTo(ctx, s.ID); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			x.Problem = err.Error()
		} else {
			x.Server = s
			x.Allowed = slices.DeleteFunc(slices.Clone(now), func(t mcp.Tool) bool { return s.May(t) != nil })
		}
		out = append(out, x)
	}
	return out, nil
}

// ConnectServer connects to a server that is on, so that the screens can show how
// it is doing.
func (e *Engine) ConnectServer(ctx context.Context, id string) error {
	_, s, _, err := e.linkTo(ctx, id)
	if on, _ := e.Gateway(); err == nil && on && s.UsesProxy() {
		_, _ = e.openProxy(ctx) // ProxyState says how that went
	}
	e.emit(Event{})
	return err
}

// placeOf names the computer an action runs on.
func (e *Engine) placeOf(c checked) string {
	if c.call != nil {
		return casefile.ThisComputer
	}
	return e.toolsHost()
}
