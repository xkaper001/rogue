package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	link "github.com/xkaper001/rogue/internal/app"
)

// MCPServer is what "rogue mcp list --json" writes about each server.
type MCPServer struct {
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	Place      string    `json:"place"`
	Firewall   bool      `json:"through_firewall"`
	Workspaces int       `json:"on_in_workspaces"`
	StillSet   bool      `json:"still_uses_traffic_proxy"`
	Tools      []MCPTool `json:"tools"`
}

// MCPTool is one of its tools, with Rogue's own label.
type MCPTool struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Allowed bool   `json:"allowed"`
}

func (a *app) mcpCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "mcp", Short: "The MCP servers you added, such as Burp Suite",
		Long: `The MCP servers you added, such as Burp Suite.

Add them, and choose what each tool may do, in the screens: Settings, MCP servers.`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	cmd.AddCommand(&cobra.Command{Use: "list", Short: "List them. This contacts none of them", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.listServers(cmd.Context()) }})
	return cmd
}

func (a *app) listServers(ctx context.Context) error {
	l := a.link()
	list, err := l.Servers()
	if err != nil {
		return err
	}
	users, err := l.ServerUsers(ctx, nil)
	left, leftErr := l.LeftBehind()
	if err := errors.Join(err, leftErr); err != nil {
		return err
	}
	still := map[string]bool{}
	for _, s := range left {
		still[s.ID] = true
	}
	out := []MCPServer{}
	for _, s := range list {
		x := MCPServer{Name: s.Name, Kind: string(s.Preset), Place: s.Where(), Firewall: s.UsesProxy(), Workspaces: users[s.ID], StillSet: still[s.ID], Tools: []MCPTool{}}
		for _, t := range s.Tools {
			if !s.Never(t.Name) { // the agent never gets those
				x.Tools = append(x.Tools, MCPTool{t.Name, string(t.Risk()), t.Allowed})
			}
		}
		out = append(out, x)
	}
	if a.json {
		return a.print(out)
	}
	if len(out) == 0 {
		fmt.Fprintln(a.out, "No servers yet. Add one in the screens: Settings, MCP servers.")
		return nil
	}
	for _, x := range out {
		a.showServer(x)
	}
	return nil
}

func (a *app) showServer(x MCPServer) {
	allowed := 0
	for _, t := range x.Tools {
		if t.Allowed {
			allowed++
		}
	}
	traffic := "outside Rogue's firewall"
	if x.Firewall {
		traffic = "through Rogue's firewall"
	}
	fmt.Fprintf(a.out, "%s\n", link.Escape(x.Name))
	fmt.Fprintf(a.out, "  Address  %s\n", link.Escape(x.Place))
	fmt.Fprintf(a.out, "  Traffic  %s\n", traffic)
	fmt.Fprintf(a.out, "  Tools    %d of %d allowed\n", allowed, len(x.Tools))
	fmt.Fprintf(a.out, "  On in    %d of your workspaces\n", x.Workspaces)
	if x.StillSet {
		fmt.Fprintf(a.out, "  Still points at Rogue's firewall. Open Rogue to give it its old settings back.\n")
	}
}
