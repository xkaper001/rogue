package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/mcp"
)

// Call is what the operator sees of a call to a server before they decide.
type Call = engine.CallShown

// ProxyState is how the traffic proxy is doing.
type ProxyState = engine.ProxyState

// ServerUse is a server that is on in a workspace.
type ServerUse struct {
	ID, Name string
	Covered  bool // what it sends goes through Rogue's firewall
	ServerState
}

// mostKept is how many refused connections of the proxy are shown.
const mostKept = 20

// serversNow reads what the screens show of the servers here.
func (w *Workspace) serversNow(ctx context.Context, s *Snapshot) error {
	list, err := w.e.ServersInUse(ctx)
	if err != nil {
		return err
	}
	for _, x := range list {
		st, err := w.e.ServerState(ctx, x.ID)
		if err != nil {
			return err
		}
		s.Servers = append(s.Servers, ServerUse{x.ID, x.Name, x.UsesProxy(), st})
	}
	s.Proxy = w.e.ProxyState()
	blocked, err := w.e.Case().BlockedTraffic(ctx, mostKept)
	for _, b := range blocked {
		s.ProxyBlocked = append(s.ProxyBlocked, b.String())
	}
	return err
}

// ServerUsers counts the workspaces that each server is on in, by its ID. The
// closed ones say what they had when they were closed. open may be nil.
func (a *App) ServerUsers(ctx context.Context, open *Workspace) (map[string]int, error) {
	list, err := a.List()
	if err != nil {
		return nil, err
	}
	a.files.Lock()
	var known []recent
	err = readFile(recentFile, &known)
	a.files.Unlock()
	out := map[string]int{}
	for _, r := range known {
		there := slices.ContainsFunc(list, func(l Listed) bool { return l.Folder == r.Folder })
		if !there || open != nil && r.Folder == open.folder {
			continue
		}
		for _, id := range r.Servers {
			out[id]++
		}
	}
	if open == nil || err != nil {
		return out, err
	}
	ids, err := open.e.ServersOn(ctx)
	for _, id := range ids {
		out[id]++
	}
	return out, err
}

// rememberServers notes which servers are on here, for when the workspace is
// closed.
func (w *Workspace) rememberServers() error {
	ids, err := w.e.ServersOn(context.Background())
	if err != nil {
		return err
	}
	return w.a.remember(w.folder, func(r *recent) { r.Servers = ids })
}

// callName is the server and the tool of a call, without what was sent.
func callName(command string) string {
	name, _, _ := strings.Cut(command, " {")
	return name
}

// SetToolLabel changes the label in a server that is not saved yet. See LabelTool.
func SetToolLabel(s *Server, tool, label string, sure bool) error {
	return s.SetLabel(tool, action.Risk(label), sure)
}

// ReadTool asks a server how it describes a tool now. The words are its own.
func (a *App) ReadTool(ctx context.Context, s Server, tool string) (string, error) {
	l, err := a.dial(ctx, s)
	if err != nil {
		return "", err
	}
	defer l.Close()
	list, _, err := l.Tools(ctx)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(list, func(t mcp.Tool) bool { return t.Name == tool })
	if i < 0 {
		return "", fmt.Errorf("%s has no tool %q any more", s.Name, tool)
	}
	said := strings.TrimSpace(list[i].Description)
	if said == "" {
		said = "It says nothing about this tool."
	}
	var fields any
	if err := json.Unmarshal(list[i].Schema, &fields); err != nil || fields == nil {
		return said, nil
	}
	b, err := json.MarshalIndent(fields, "", "  ")
	return said + "\n\nWhat it takes:\n" + string(b), errors.Join(err, ctx.Err())
}
