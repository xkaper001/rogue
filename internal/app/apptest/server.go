package apptest

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"sync"

	"github.com/xkaper001/rogue/internal/burp/burptest"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/mcp"
)

// Server is a made-up MCP server.
type Server struct {
	mu     sync.Mutex
	tools  []mcp.Tool
	calls  []string
	tokens []string
	Err    error          // what connecting answers
	Burp   *burptest.Burp // if set, it has this one's tools and answers
	Answer func(tool string, input json.RawMessage) (mcp.Result, error)
}

// IsBurp gives the server the tools and answers of a made-up Burp.
func (s *Server) IsBurp() *burptest.Burp {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Burp = burptest.New()
	return s.Burp
}

// Has gives the server these tools, each with a made-up description.
func (s *Server) Has(names ...string) *Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = nil
	for _, n := range names {
		s.tools = append(s.tools, mcp.Tool{Name: n, Description: "Made-up tool " + n, Schema: json.RawMessage(`{"type":"object"}`), Hash: "first " + n})
	}
	return s
}

// Change makes a tool another one than before.
func (s *Server) Change(name, description string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.tools {
		if s.tools[i].Name == name {
			s.tools[i].Description, s.tools[i].Hash = description, "changed to "+description
		}
	}
}

// Calls lists what was called, with the input.
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// Tokens lists the token of each connection, and so also counts them.
func (s *Server) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.tokens)
}

func (s *Server) dial(_ context.Context, at mcp.Server) (engine.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return nil, s.Err
	}
	s.tokens = append(s.tokens, at.Token)
	return &serverSession{s: s, gone: make(chan struct{})}, nil
}

type serverSession struct {
	s    *Server
	gone chan struct{}
	once sync.Once
}

func (l *serverSession) Tools(context.Context) ([]mcp.Tool, []mcp.Odd, error) {
	l.s.mu.Lock()
	defer l.s.mu.Unlock()
	if l.s.Burp != nil {
		var out []mcp.Tool
		for _, n := range burptest.Tools {
			out = append(out, mcp.Tool{Name: n, Hash: "first " + n})
		}
		return out, nil, l.s.Err
	}
	return slices.Clone(l.s.tools), nil, l.s.Err
}

func (l *serverSession) Call(ctx context.Context, tool string, input json.RawMessage) (mcp.Result, error) {
	l.s.mu.Lock()
	l.s.calls = append(l.s.calls, tool+" "+string(input))
	answer, made := l.s.Answer, l.s.Burp
	l.s.mu.Unlock()
	if made != nil {
		return made.Call(ctx, tool, input)
	}
	if answer == nil {
		return mcp.Result{Text: "the answer of " + tool}, nil
	}
	return answer(tool, input)
}

func (l *serverSession) Gone() <-chan struct{} { return l.gone }
func (l *serverSession) Close()                { l.once.Do(func() { close(l.gone) }) }

// Quiet listens at a made-up port of this computer, where nobody ever connects.
func Quiet() (net.Listener, error) { return &quiet{closed: make(chan struct{})}, nil }

type quiet struct {
	once   sync.Once
	closed chan struct{}
}

func (q *quiet) Accept() (net.Conn, error) { <-q.closed; return nil, net.ErrClosed }
func (q *quiet) Close() error              { q.once.Do(func() { close(q.closed) }); return nil }
func (q *quiet) Addr() net.Addr            { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 40123} }
