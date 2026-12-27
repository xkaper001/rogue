package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/mcp"
	"github.com/xkaper001/rogue/internal/servers"
)

// Server is an MCP server the operator added, without its token.
type Server = servers.Server

// ServerTool is one of its tools.
type ServerTool = servers.Tool

// ServerState is how a server is doing in the open workspace.
type ServerState = engine.ServerState

// The kinds of servers.
const (
	Burp        = string(servers.Burp)
	Ghidra      = string(servers.Ghidra)
	OtherServer = string(servers.Other)
)

// ErrLower means that a label goes down, which needs its own yes.
var ErrLower = servers.ErrLower

// Labels lists what a tool can count as, from the least to the most.
var Labels = []string{string(action.Passive), string(action.Active), string(action.Intrusive)}

const (
	serversFile     = "servers.json"
	serverDraftFile = "new-server.json"
)

// ServerKind describes a kind of server that can be added.
type ServerKind struct{ Kind, Title, About string }

// ServerKinds lists them.
func ServerKinds() (out []ServerKind) {
	for _, p := range servers.Presets() {
		s := servers.About(p)
		out = append(out, ServerKind{string(p), s.Title, s.About})
	}
	return out
}

// Servers lists the MCP servers the operator added.
func (a *App) Servers() (list []Server, err error) {
	a.files.Lock()
	defer a.files.Unlock()
	return list, readFile(serversFile, &list)
}

// changeServers writes the list, then forgets the tokens nothing uses any more.
func (a *App) changeServers(change func([]Server) ([]Server, error)) error {
	a.files.Lock()
	defer a.files.Unlock()
	var list []Server
	if err := readFile(serversFile, &list); err != nil {
		return err
	}
	old := slices.Clone(list)
	list, err := change(list)
	if err != nil {
		return err
	}
	err = writeFile(serversFile, list)
	for _, o := range old {
		if err == nil && o.TokenID != "" && !usesToken(list, o.TokenID) {
			err = servers.ForgetToken(o.TokenID)
		}
	}
	return err
}

func usesToken(list []Server, id string) bool {
	return slices.ContainsFunc(list, func(s Server) bool { return s.TokenID == id })
}

// changeServer changes one server of the list.
func (a *App) changeServer(id string, change func(*Server) error) error {
	return a.changeServers(func(list []Server) ([]Server, error) {
		i := slices.IndexFunc(list, func(s Server) bool { return s.ID == id })
		if i < 0 {
			return nil, errGone
		}
		return list, change(&list[i])
	})
}

var errGone = errors.New("this server is not in your list any more")

// RemoveServer forgets a server and its token. Nothing changes on the server.
func (a *App) RemoveServer(id string) error {
	left, err := a.LeftBehind()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(left, func(s Server) bool { return s.ID == id }) {
		return ErrOldSettings
	}
	return a.changeServers(func(list []Server) ([]Server, error) {
		return slices.DeleteFunc(list, func(s Server) bool { return s.ID == id }), nil
	})
}

// AllowTool switches a tool of a server on or off, in every workspace that uses
// the server.
func (a *App) AllowTool(id, tool string, on bool) error {
	return a.changeServer(id, func(s *Server) error { return s.Allow(tool, on) })
}

// LabelTool changes what a tool counts as. Without sure, going down answers
// ErrLower.
func (a *App) LabelTool(id, tool, label string, sure bool) error {
	return a.changeServer(id, func(s *Server) error { return s.SetLabel(tool, action.Risk(label), sure) })
}

// ServerDraft is what was answered so far about a server that is being added. A
// token is never part of it.
type ServerDraft struct {
	Server
	Step string `json:"step,omitempty"`
}

// NewServerDraft starts one.
func NewServerDraft() ServerDraft { return ServerDraft{Server: Server{ID: rand.Text()}} }

// LoadServerDraft returns the answers from an earlier time, or new ones.
func (a *App) LoadServerDraft() (ServerDraft, error) {
	a.files.Lock()
	defer a.files.Unlock()
	d := NewServerDraft()
	err := readFile(serverDraftFile, &d)
	return d, err
}

// SaveServerDraft keeps the answers.
func (a *App) SaveServerDraft(d ServerDraft) error {
	a.files.Lock()
	defer a.files.Unlock()
	return writeFile(serverDraftFile, d)
}

// SetServerKind fills in what Rogue knows about a kind of server.
func (a *App) SetServerKind(s *Server, kind string) error {
	if err := a.DropToken(s); err != nil {
		return err
	}
	about := servers.About(servers.Preset(kind))
	if about.Title == "" {
		return errors.New("there is no such kind of server")
	}
	list, err := a.Servers()
	if err != nil {
		return err
	}
	name := about.Title
	if kind == OtherServer {
		name = "My server"
	}
	*s = Server{ID: s.ID, Preset: servers.Preset(kind), Name: freeServerName(list, name), Address: about.Address, Command: slices.Clone(about.Command)}
	return nil
}

func freeServerName(list []Server, name string) string {
	taken := func(n string) bool {
		return slices.ContainsFunc(list, func(s Server) bool { return strings.EqualFold(s.Name, n) })
	}
	out := name
	for i := 2; taken(out); i++ {
		out = fmt.Sprintf("%s %d", name, i)
	}
	return out
}

// SetServerPlace reads an address or a command as someone types it. A command is
// split at spaces, with quotes around a part that holds one. No shell reads it.
func (a *App) SetServerPlace(s *Server, text string) error {
	next := *s
	text = strings.TrimSpace(text)
	if isAddress(text) {
		at, err := mcp.CheckAddress(text)
		if err != nil {
			return err
		}
		if s.Preset == servers.Burp && strings.Count(at, "/") <= 3 {
			at = strings.TrimSuffix(at, "/") + "/mcp"
		}
		next.Address, next.Command = at, nil
	} else {
		words, err := splitWords(text)
		if err != nil {
			return err
		}
		next.Address, next.Command = "", words
	}
	if err := next.Check(); err != nil {
		return err
	}
	if next.Address == s.Address && slices.Equal(next.Command, s.Command) {
		return nil
	}
	// A token is only for the server it was typed for, and so is what was learned.
	if err := a.DropToken(s); err != nil {
		return err
	}
	s.Address, s.Command, s.Tools, s.Seen, s.Checked = next.Address, next.Command, nil, false, time.Time{}
	return nil
}

// isAddress tells an address from a command: it has no spaces, and either names
// a scheme or a port.
func isAddress(s string) bool {
	if strings.ContainsAny(s, " \t'\"") || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") {
		return false
	}
	host, _, _ := strings.Cut(s, "/")
	return strings.Contains(s, "://") || strings.Contains(host, ":")
}

func splitWords(s string) (out []string, err error) {
	var word strings.Builder
	quote, in := rune(0), false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t':
			if in {
				out = append(out, word.String())
			}
			word.Reset()
			in = false
		default:
			word.WriteRune(r)
			in = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is missing")
	}
	if in {
		out = append(out, word.String())
	}
	return out, nil
}

// ServerPlace is where a server is, as SetServerPlace reads it.
func ServerPlace(s Server) string {
	if len(s.Command) == 0 {
		return s.Where()
	}
	words := slices.Clone(s.Command)
	for i, w := range words {
		if w == "" || strings.ContainsAny(w, " \t\"") {
			words[i] = "'" + w + "'"
		} else if strings.Contains(w, "'") {
			words[i] = `"` + w + `"`
		}
	}
	return strings.Join(words, " ")
}

// SetServerName changes the name of a server that is being added.
func (a *App) SetServerName(s *Server, name string) error {
	next := *s
	next.Name = strings.TrimSpace(name)
	if err := next.Check(); err != nil {
		return err
	}
	list, err := a.Servers()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list, func(o Server) bool { return o.ID != s.ID && strings.EqualFold(o.Name, next.Name) }) {
		return fmt.Errorf("there is already a server called %s", next.Name)
	}
	s.Name = next.Name
	return nil
}

// SetToken keeps the token of a server in the keychain. Nothing means that it
// needs none.
func (a *App) SetToken(s *Server, text string) error {
	text, id := strings.TrimSpace(text), ""
	if text != "" {
		// Under a new name, so that a saved server never gets the token of a
		// change that was not finished.
		id = rand.Text()
		if err := servers.SaveToken(id, text); err != nil {
			return err
		}
	}
	err := a.DropToken(s)
	s.TokenID = id
	return err
}

// DropToken takes the token from an answer. The keychain forgets it, unless a
// saved server uses it.
func (a *App) DropToken(s *Server) error {
	id := s.TokenID
	s.TokenID = ""
	if id == "" {
		return nil
	}
	list, err := a.Servers()
	if err != nil || usesToken(list, id) {
		return err
	}
	return servers.ForgetToken(id)
}

// CheckServer connects to a server once and lists its tools. It changes only s.
// odd says which tools Rogue does not take, and why.
func (a *App) CheckServer(ctx context.Context, s *Server) (odd []string, err error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	l, err := a.dial(ctx, *s)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	tools, left, err := l.Tools(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range left {
		odd = append(odd, o.Name+": "+o.Why)
	}
	s.Learn(tools)
	s.Checked = time.Now()
	return odd, nil
}

// AddServer saves a server that was checked, and forgets the draft. It is off in
// every workspace.
func (a *App) AddServer(s Server) error {
	if err := s.Check(); err != nil {
		return err
	}
	if s.Checked.IsZero() {
		return errors.New("check the server first")
	}
	err := a.changeServers(func(list []Server) ([]Server, error) {
		if slices.ContainsFunc(list, func(o Server) bool { return o.ID == s.ID || strings.EqualFold(o.Name, s.Name) }) {
			return nil, fmt.Errorf("there is already a server called %s", s.Name)
		}
		return append(list, s), nil
	})
	if err != nil {
		return err
	}
	return a.SaveServerDraft(NewServerDraft())
}

// TestServer checks a saved server and keeps what changed. New and changed tools
// are off.
func (a *App) TestServer(ctx context.Context, id string) (odd []string, err error) {
	list, err := a.Servers()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(s Server) bool { return s.ID == id })
	if i < 0 {
		return nil, errors.New("this server is not in your list any more")
	}
	l, err := a.dial(ctx, list[i])
	if err != nil {
		return nil, err
	}
	defer l.Close()
	tools, left, err := l.Tools(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range left {
		odd = append(odd, o.Name+": "+o.Why)
	}
	return odd, a.changeServer(id, func(s *Server) error {
		s.Learn(tools)
		s.Checked = time.Now()
		return nil
	})
}

func (a *App) dial(ctx context.Context, s Server) (engine.Session, error) {
	at, err := s.At()
	if err != nil {
		return nil, err
	}
	if a.Dial != nil {
		return a.Dial(ctx, at)
	}
	l, err := mcp.Dial(ctx, at)
	if err != nil {
		return nil, err // not l, which would be a nil that is not nil
	}
	return l, nil
}

// serverList is what the engine sees of the list.
type serverList struct{ a *App }

func (l serverList) List() ([]Server, error) { return l.a.Servers() }

func (l serverList) Dial(ctx context.Context, s Server) (engine.Session, error) {
	return l.a.dial(ctx, s)
}

func (l serverList) Hold(s Server, who string) (*burp.Hold, error) {
	dir, err := home()
	if err != nil {
		return nil, err
	}
	l.a.holds.Lock()
	defer l.a.holds.Unlock()
	return burp.Take(dir, s.Port(), who)
}

func (l serverList) Learn(id string, now []mcp.Tool) (out Server, err error) {
	list, err := l.List()
	if err != nil {
		return out, err
	}
	if i := slices.IndexFunc(list, func(s Server) bool { return s.ID == id }); i >= 0 {
		if out = list[i]; !out.Learn(now) {
			return out, nil // the usual case writes nothing
		}
	}
	err = l.a.changeServer(id, func(s *Server) error {
		s.Learn(now)
		out = *s
		return nil
	})
	return out, err
}

// UseServer switches a server on or off for this workspace.
func (w *Workspace) UseServer(ctx context.Context, id string, on bool) error {
	if err := w.e.UseServer(ctx, id, on); err != nil {
		return err
	}
	return w.rememberServers()
}

// ServerState reports how a server is doing here. It contacts nobody.
func (w *Workspace) ServerState(ctx context.Context, id string) (ServerState, error) {
	return w.e.ServerState(ctx, id)
}

// ConnectServer connects to a server that is on.
func (w *Workspace) ConnectServer(ctx context.Context, id string) error {
	return w.e.ConnectServer(ctx, id)
}

// CheckCall says what a call that the agent suggested, or that was skipped, would
// do if the operator starts it.
func (w *Workspace) CheckCall(ctx context.Context, id int64) (Check, error) {
	ask, ok := w.e.Asked(id)
	if !ok {
		return Check{}, errors.New("this was suggested before Rogue opened this workspace, and what is saved has its secrets hidden. Ask the agent to suggest it again")
	}
	ask.Actor, ask.Mode, ask.Job, ask.Step = action.Operator, action.Direct, 0, 0
	if w.mode.Load() == action.Learn {
		ask.Mode = action.Learn
	}
	p, err := w.e.Preview(ctx, ask)
	return checkOf(ask, p), err
}
