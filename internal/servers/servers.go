// Package servers knows the MCP servers the operator added: where each one is,
// which of its tools are allowed, and what each tool does to a target. It
// contacts nobody. Nothing a server says about itself changes a label here.
package servers

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/mcp"
)

// Tool is what the operator decided about one tool of a server.
type Tool struct {
	Name    string      `json:"name"`
	Allowed bool        `json:"allowed,omitempty"`
	Label   action.Risk `json:"label,omitempty"`
	Hash    string      `json:"hash"` // of its name, description and fields, as the operator last saw them
	Changed bool        `json:"changed,omitempty"`
}

// Risk is the label of a tool. One without a label counts as active.
func (t Tool) Risk() action.Risk {
	if t.Label == action.Passive || t.Label == action.Intrusive {
		return t.Label
	}
	return action.Active
}

// Server is one server the operator added.
type Server struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Preset  Preset    `json:"preset"`
	Address string    `json:"address,omitempty"`
	Command []string  `json:"command,omitempty"`
	TokenID string    `json:"token_id,omitempty"` // names it in the keychain
	Tools   []Tool    `json:"tools,omitempty"`
	Seen    bool      `json:"seen,omitempty"` // its tools were listed before, so a new one is new
	Checked time.Time `json:"checked,omitzero"`
}

var goodName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$`)

// Check reports what is wrong with a server.
func (s Server) Check() error {
	switch {
	case s.ID == "":
		return errors.New("the server has no ID")
	case !goodName.MatchString(s.Name) || strings.TrimSpace(s.Name) != s.Name:
		return errors.New("a name has up to 40 letters, digits, spaces, dots, - and _")
	case specs[s.Preset].Title == "":
		return fmt.Errorf("unknown kind of server %q", string(s.Preset))
	case (s.Address == "") == (len(s.Command) == 0):
		return errors.New("a server has either an address or a command")
	case len(s.Command) > 0:
		return mcp.CheckCommand(s.Command)
	}
	a, err := mcp.CheckAddress(s.Address)
	if err != nil {
		return err
	}
	if a != s.Address {
		return errors.New("the address is not written as Rogue saves it")
	}
	if s.UsesProxy() && !onThisComputer(a) {
		return errors.New("this server must run on this computer, because the traffic proxy it uses is only here. Type an address such as 127.0.0.1:9876")
	}
	return nil
}

func onThisComputer(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return u.Hostname() == "localhost" || err == nil && a.IsLoopback()
}

// UsesProxy reports whether everything the server sends to a target goes through
// the traffic proxy, and so through the gateway.
func (s Server) UsesProxy() bool { return specs[s.Preset].proxy }

// At is where to reach the server, with its token.
func (s Server) At() (mcp.Server, error) {
	at := mcp.Server{Address: s.Address, Command: slices.Clone(s.Command)}
	if s.Preset == Burp {
		at.Older = strings.TrimSuffix(s.Address, "mcp")
	}
	if s.TokenID == "" {
		return at, nil
	}
	var err error
	at.Token, err = token(s.TokenID)
	return at, err
}

// Port is where a server on this computer listens, or 0.
func (s Server) Port() int {
	u, err := url.Parse(s.Address)
	if err != nil || s.Address == "" {
		return 0
	}
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	return map[string]int{"http": 80, "https": 443}[u.Scheme]
}

// Where is the address or command, as people read it.
func (s Server) Where() string {
	if len(s.Command) > 0 {
		return strings.Join(s.Command, " ")
	}
	if u, err := url.Parse(s.Address); err == nil && s.Preset == Burp {
		return u.Host
	}
	return s.Address
}

// Tool finds a tool by its exact name.
func (s Server) Tool(name string) (Tool, bool) {
	i := slices.IndexFunc(s.Tools, func(t Tool) bool { return t.Name == name })
	if i < 0 {
		return Tool{}, false
	}
	return s.Tools[i], true
}

// May says why the agent may not use a tool, or nil. now is the tool as the
// server describes it at this moment.
func (s Server) May(now mcp.Tool) error {
	t, ok := s.Tool(now.Name)
	switch {
	case s.Never(now.Name):
		return fmt.Errorf("%s of %s changes its settings, and the agent never gets it", now.Name, s.Name)
	case !ok:
		return fmt.Errorf("%s of %s is new, so it is off until the operator allows it", now.Name, s.Name)
	case t.Changed || t.Hash != now.Hash:
		return fmt.Errorf("%s of %s changed since the operator allowed it, so it is off until they look at it again", now.Name, s.Name)
	case !t.Allowed:
		return fmt.Errorf("%s of %s is off", now.Name, s.Name)
	}
	return nil
}

// Learn takes over the list of tools that a server has now. A tool that is new
// or changed is off, except for the ones a preset knows, the first time. It
// reports whether anything is different.
func (s *Server) Learn(now []mcp.Tool) bool {
	var out []Tool
	for _, n := range now {
		t, known := s.Tool(n.Name)
		switch {
		case !known:
			t = Tool{Name: n.Name, Hash: n.Hash, Label: s.known(n.Name).label}
			t.Allowed = !s.Seen && s.known(n.Name).on
		case t.Hash != n.Hash:
			t.Hash, t.Allowed, t.Changed = n.Hash, false, true
		}
		out = append(out, t)
	}
	slices.SortStableFunc(out, func(a, b Tool) int { return s.place(a.Name) - s.place(b.Name) })
	different := !s.Seen || !slices.Equal(s.Tools, out)
	s.Tools, s.Seen = out, true
	return different
}

// Allow switches a tool on or off. Only the operator does this.
func (s *Server) Allow(name string, on bool) error {
	i := slices.IndexFunc(s.Tools, func(t Tool) bool { return t.Name == name })
	switch {
	case i < 0:
		return fmt.Errorf("%s has no tool %q", s.Name, name)
	case on && s.Never(name):
		return fmt.Errorf("%s changes how %s works, so the agent never gets it", name, s.Name)
	}
	s.Tools[i].Allowed, s.Tools[i].Changed = on, false
	return nil
}

// ErrLower means that a label would go down, which needs a second yes.
var ErrLower = errors.New("a lower label lets the agent use this with fewer questions")

// SetLabel changes what a tool counts as. Going down needs sure. A tool that a
// preset knows to reach a target never becomes passive.
func (s *Server) SetLabel(name string, to action.Risk, sure bool) error {
	i := slices.IndexFunc(s.Tools, func(t Tool) bool { return t.Name == name })
	switch {
	case i < 0:
		return fmt.Errorf("%s has no tool %q", s.Name, name)
	case rank(to) < 0:
		return fmt.Errorf("there is no label %q", string(to))
	case s.Never(name):
		return fmt.Errorf("%s changes how %s works, so the agent never gets it", name, s.Name)
	case to == action.Passive && s.known(name).reaches:
		return fmt.Errorf("%s reaches a target, so it cannot be passive", name)
	case rank(to) < rank(s.Tools[i].Risk()) && !sure:
		return ErrLower
	}
	s.Tools[i].Label = to
	return nil
}

func rank(r action.Risk) int {
	return slices.Index([]action.Risk{action.Passive, action.Active, action.Intrusive}, r)
}

const service = "rogue"

func tokenName(id string) string { return "server/" + id }

// SaveToken puts the token of a server in the system's keychain.
func SaveToken(id, value string) error {
	if value == "" || strings.ContainsFunc(value, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("a token has no spaces or special letters in it. Copy it again")
	}
	if err := keyring.Set(service, tokenName(id), value); err != nil {
		return fmt.Errorf("saving to the keychain: %w", err)
	}
	return nil
}

// ForgetToken removes a token from the keychain.
func ForgetToken(id string) error {
	if err := keyring.Delete(service, tokenName(id)); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("removing the token from the keychain: %w", err)
	}
	return nil
}

func token(id string) (string, error) {
	v, err := keyring.Get(service, tokenName(id))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errors.New("the token is not in the keychain any more. Remove the server in Settings, MCP servers, and add it again")
	} else if err != nil {
		return "", fmt.Errorf("reading the token from the keychain: %w", err)
	}
	return v, nil
}
