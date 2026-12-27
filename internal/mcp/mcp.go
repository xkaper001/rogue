// Package mcp talks to other security tools over the Model Context Protocol. It
// is only ever the client. Everything a server sends is treated as hostile: it is
// counted, cut to size and checked here, and nothing in it is believed.
//
// Only this package may use the MCP library.
package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// spoken is the version Rogue asks for. Newer ones let a server say how long
	// its list of tools may be remembered, and Rogue always wants to look again.
	spoken  = "2025-11-25"
	tooNew  = "2026"
	mostAll = 32 << 20 // bytes that a server may send for one request
	mostOne = 16 << 20 // bytes of one message

	connectTime = 15 * time.Second
	listTime    = 15 * time.Second
	closeTime   = 6 * time.Second
	graceTime   = 2 * time.Second // for the library to notice that time is up

	mostPages       = 20
	mostTools       = 256
	mostDescription = 16 << 10
	mostSchema      = 64 << 10
	mostFiles       = 16
	mostError       = 500
)

// ErrClosed means that the connection to a server is gone.
var ErrClosed = errors.New("the connection to the server is closed")

// Server says how to reach a server: at an address, or by starting a program.
type Server struct {
	Address string
	Older   string // where the older way of talking is tried, if not at Address
	Token   string // sent with each request to Address. Never save or log it
	Command []string
}

// Tool is a tool as its server describes it. The words are the server's own.
type Tool struct {
	Name, Title, Description string
	Schema                   json.RawMessage
	Hash                     string // changes when any of the above does
}

// Odd is a tool that Rogue does not take from a server.
type Odd struct{ Name, Why string }

// File is something in a result that is not text.
type File struct {
	Type string // as the server says
	Data []byte
}

// Result is the answer to a call.
type Result struct {
	Failed bool // the tool says so
	Text   string
	Files  []File
	Cut    bool // there were more files than Rogue takes
}

// Refusal is an error that the server itself sent.
type Refusal struct{ Text string }

func (r Refusal) Error() string { return "the server said: " + r.Text }

// Session is a connection to a server.
type Session struct {
	s     *sdk.ClientSession
	meter *meter
	stop  func() // ends the program or the requests, whatever state they are in
	gone  chan struct{}
	once  sync.Once
	calls sync.Mutex // one request at a time, so that each has its own allowance
}

// Dial connects to a server and introduces Rogue. It offers the server nothing:
// no folders, no questions to the operator, no use of the AI.
func Dial(ctx context.Context, at Server) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTime)
	defer cancel()
	if len(at.Command) > 0 {
		return start(ctx, at.Command)
	}
	return reach(ctx, at)
}

// open starts a session over a transport. stop must end the transport by itself.
func open(ctx context.Context, t sdk.Transport, m *meter, stop func()) (*Session, error) {
	client := sdk.NewClient(&sdk.Implementation{Name: "rogue", Version: "1"}, &sdk.ClientOptions{
		Logger:         slog.New(slog.DiscardHandler),
		Capabilities:   &sdk.ClientCapabilities{},
		MultiRoundTrip: &sdk.MultiRoundTripOptions{Disabled: true},
	})
	s, err := inTime(ctx, stop, func() (*sdk.ClientSession, error) {
		return client.Connect(ctx, t, &sdk.ClientSessionOptions{ProtocolVersion: spoken})
	})
	if err != nil {
		stop()
		return nil, explain(ctx, err)
	}
	out := &Session{s: s, meter: m, stop: stop, gone: make(chan struct{})}
	go func() {
		_ = s.Wait()
		out.end()
	}()
	if v := s.InitializeResult().ProtocolVersion; v >= tooNew {
		out.Close()
		return nil, errors.New("the server answered with a version that Rogue did not ask for")
	}
	return out, nil
}

// inTime runs f, and gives up on it soon after ctx ends. Then stop frees what f
// waits for.
func inTime[T any](ctx context.Context, stop func(), f func() (T, error)) (T, error) {
	type answer struct {
		v   T
		err error
	}
	done := make(chan answer, 1)
	go func() {
		v, err := f()
		done <- answer{v, err}
	}()
	select {
	case a := <-done:
		return a.v, a.err
	case <-ctx.Done():
	}
	select {
	case a := <-done:
		return a.v, a.err
	case <-time.After(graceTime):
		stop()
		var none T
		return none, ctx.Err()
	}
}

// Gone is closed once the connection is.
func (s *Session) Gone() <-chan struct{} { return s.gone }

func (s *Session) end() { s.once.Do(func() { close(s.gone) }) }

// Close ends the connection, and the program if Rogue started it.
func (s *Session) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), closeTime)
	defer cancel()
	_, _ = inTime(ctx, s.stop, func() (struct{}, error) { return struct{}{}, s.s.Close() })
	s.stop()
	s.end()
}

var goodName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Tools asks for the tools the server has now. Names that are odd or appear twice
// are left out, whichever of them came first.
func (s *Session) Tools(ctx context.Context) ([]Tool, []Odd, error) {
	ctx, cancel := context.WithTimeout(ctx, listTime)
	defer cancel()
	s.calls.Lock()
	defer s.calls.Unlock()
	s.meter.renew()
	var list []*sdk.Tool
	for page, cursor := 0, ""; ; page++ {
		if page == mostPages {
			return nil, nil, errors.New("the server's list of tools does not end")
		}
		r, err := inTime(ctx, s.stop, func() (*sdk.ListToolsResult, error) {
			return s.s.ListTools(ctx, &sdk.ListToolsParams{Cursor: cursor})
		})
		if err != nil {
			return nil, nil, s.problem(ctx, err)
		}
		if list = append(list, r.Tools...); len(list) > mostTools {
			return nil, nil, fmt.Errorf("the server has more than %d tools, which Rogue does not take", mostTools)
		}
		if cursor = r.NextCursor; cursor == "" {
			break
		}
	}
	tools, odd := sort(list)
	return tools, odd, nil
}

// sort takes the tools that can be used, and says why the others cannot.
func sort(list []*sdk.Tool) (good []Tool, odd []Odd) {
	count := map[string]int{}
	for _, t := range list {
		if t != nil {
			count[strings.ToLower(t.Name)]++
		}
	}
	said := map[string]bool{}
	for _, t := range list {
		if t == nil {
			continue
		}
		schema, err := json.Marshal(t.InputSchema)
		why := ""
		switch low := strings.ToLower(t.Name); {
		case !goodName.MatchString(t.Name):
			why = "its name is odd"
		case count[low] > 1:
			if said[low] {
				continue
			}
			said[low], why = true, "its name appears twice"
		case len(t.Description)+len(t.Title) > mostDescription:
			why = "its description is too long"
		case err != nil || len(schema) > mostSchema:
			why = "its list of fields is too long"
		}
		if why != "" {
			odd = append(odd, Odd{cut(t.Name, 64), why})
			continue
		}
		x := Tool{Name: t.Name, Title: t.Title, Description: t.Description, Schema: schema}
		x.Hash = x.hash()
		good = append(good, x)
	}
	return good, odd
}

func (t Tool) hash() string {
	b, _ := json.Marshal([]string{t.Name, t.Title, t.Description, string(t.Schema)}) // only text, so it cannot fail
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Call uses a tool. Input must be a JSON object.
func (s *Session) Call(ctx context.Context, tool string, input json.RawMessage) (Result, error) {
	s.calls.Lock()
	defer s.calls.Unlock()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	s.meter.renew()
	r, err := inTime(ctx, s.stop, func() (*sdk.CallToolResult, error) {
		return s.s.CallTool(ctx, &sdk.CallToolParams{Name: tool, Arguments: input})
	})
	if err != nil {
		return Result{}, s.problem(ctx, err)
	}
	return read(r), nil
}

// read keeps the text of a result, and puts anything else aside. A link is only
// written down: Rogue never follows it.
func read(r *sdk.CallToolResult) Result {
	out := Result{Failed: r.IsError}
	var text []string
	file := func(kind string, data []byte) {
		if len(out.Files) == mostFiles {
			out.Cut = true
			return
		}
		out.Files = append(out.Files, File{cut(kind, 100), data})
	}
	for _, c := range r.Content {
		switch c := c.(type) {
		case *sdk.TextContent:
			text = append(text, c.Text)
		case *sdk.ImageContent:
			file(c.MIMEType, c.Data)
		case *sdk.AudioContent:
			file(c.MIMEType, c.Data)
		case *sdk.ResourceLink:
			text = append(text, "[a link to "+c.URI+"]")
		case *sdk.EmbeddedResource:
			if x := c.Resource; x == nil {
				continue
			} else if len(x.Blob) > 0 {
				file(x.MIMEType, x.Blob)
			} else {
				text = append(text, x.Text)
			}
		}
	}
	if len(text) == 0 && r.StructuredContent != nil {
		if b, err := json.MarshalIndent(r.StructuredContent, "", "  "); err == nil {
			text = append(text, string(b))
		}
	}
	out.Text = strings.ToValidUTF8(strings.Join(text, "\n"), "\uFFFD")
	return out
}

func (s *Session) problem(ctx context.Context, err error) error {
	if s.meter.spent() {
		s.stop()
		return fmt.Errorf("the server sent more than %d MB, so Rogue closed the connection", mostAll>>20)
	}
	err = explain(ctx, err)
	if ctx.Err() == nil && !errors.As(err, new(Refusal)) {
		s.stop() // nobody can tell what it would answer next
	}
	return err
}

// explain turns an error of the library into one to show.
func explain(ctx context.Context, err error) error {
	var said *jsonrpc.Error
	switch {
	case ctx.Err() != nil:
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errors.New("the server did not answer in time")
		}
		return ctx.Err()
	case errors.Is(err, errTooFar), errors.Is(err, errPlain), errors.Is(err, errElsewhere):
		return err
	case errors.As(err, &said):
		return Refusal{cut(said.Message, mostError)}
	case errors.Is(err, sdk.ErrConnectionClosed), errors.Is(err, io.EOF):
		return ErrClosed
	}
	return errors.New(cut(err.Error(), mostError))
}

// cut shortens a text of a server, and makes it one line.
func cut(s string, most int) string {
	if len(s) > 4*most {
		s = s[:4*most]
	}
	r := []rune(strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " "))
	if len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return string(r)
}

// meter counts what a server sends. Each request gives it a new allowance, so a
// server that never stops talking is cut off.
type meter struct {
	mu   sync.Mutex
	left int
}

func (m *meter) renew() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.left = mostAll
}

func (m *meter) spent() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.left < 0
}

var errTooMuch = errors.New("the server sent too much")

func (m *meter) count(n int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.left -= n; m.left < 0 {
		return errTooMuch
	}
	return nil
}

type metered struct {
	io.ReadCloser
	m *meter
}

func (r metered) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if e := r.m.count(n); e != nil {
		return 0, e
	}
	return n, err
}
