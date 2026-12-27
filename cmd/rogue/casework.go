package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	link "github.com/xkaper001/rogue/internal/app"
)

func (a *app) exportCommand() *cobra.Command {
	o := link.ExportOptions{}
	var ids []string
	long := "Write what a client may get to the folder exports of the workspace. An existing file is never replaced.\n\nWhat can be exported:\n"
	for _, f := range link.ExportFormats {
		ids = append(ids, f.ID)
		long += fmt.Sprintf("  %-18s %s\n", f.ID, f.Words)
	}
	c := &cobra.Command{Use: "export <workspace>", Short: "Write the report, the findings or the evidence to a file", Args: cobra.ExactArgs(1),
		Long: long + "\nPasswords and keys are hidden. A report is the last version that you saved, and holds only findings that you confirmed.",
		RunE: func(cmd *cobra.Command, args []string) error { return a.export(cmd.Context(), args[0], o) }}
	c.Flags().StringVar(&o.What, "as", link.EverythingZip, "what to write: "+strings.Join(ids, ", "))
	c.Flags().BoolVar(&o.Aliases, "aliases", false, "replace the names of machines and domains, as well as Rogue can")
	c.Flags().BoolVar(&o.Secrets, "with-passwords", false, "leave passwords and keys readable. Rogue asks first")
	return c
}

func (a *app) graphCommand() *cobra.Command {
	return &cobra.Command{Use: "graph <workspace>", Short: "Print how things are connected, and the evidence for it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.graph(cmd.Context(), args[0]) }}
}

func (a *app) changesCommand() *cobra.Command {
	return &cobra.Command{Use: "changes <workspace>", Short: "Print what the last scan of each host saw that the one before did not", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return a.changes(cmd.Context(), args[0]) }}
}

// with opens a workspace the way the screens do, and closes it again.
func (a *app) with(ctx context.Context, name string, f func(*link.Workspace) error) error {
	ws, err := a.link().Open(ctx, name)
	if err == nil {
		a.say("%s · %s", filepath.Base(ws.Folder()), enforcement(ws.Gateway()))
		err = f(ws)
	}
	if ws != nil {
		err = errors.Join(err, ws.Close())
	}
	return err
}

func (a *app) export(ctx context.Context, name string, o link.ExportOptions) error {
	if o.Secrets {
		a.say("%s", link.ExportWarning)
		if yes, err := a.yes(ctx, "Export with every password and key in it?"); err != nil {
			return err
		} else if !yes {
			return errors.New("nothing was exported")
		}
	}
	return a.with(ctx, name, func(ws *link.Workspace) error {
		e, err := ws.Export(ctx, o)
		if errors.Is(err, link.ErrNoReport) {
			return fmt.Errorf("%w. Write it in the screens: rogue %s", err, name)
		}
		if err != nil {
			return err
		}
		if a.json {
			return a.print(map[string]any{"file": e.Path, "sha256": e.SHA256, "passwords_and_keys_hidden": !o.Secrets, "names_replaced": o.Aliases, "notes": append([]string{}, e.Notes...)})
		}
		fmt.Fprintln(a.out, link.Escape(e.Path))
		a.say("SHA-256 %s", e.SHA256)
		for _, n := range e.Notes {
			a.say("%s", link.Escape(n))
		}
		return nil
	})
}

func (a *app) graph(ctx context.Context, name string) error {
	return a.with(ctx, name, func(ws *link.Workspace) error {
		g, err := ws.Graph(ctx)
		if err != nil {
			return err
		}
		type item struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			State    string `json:"state,omitempty"`
			Evidence string `json:"evidence,omitempty"`
		}
		type line struct {
			From     string `json:"from"`
			Does     string `json:"does"`
			To       string `json:"to"`
			How      string `json:"how"`
			Evidence string `json:"evidence,omitempty"`
		}
		if a.json {
			items, links := []item{}, []line{}
			for _, i := range g.Items {
				items = append(items, item{i.ID, i.Title, i.State, i.Evidence})
			}
			for _, l := range g.Links {
				links = append(links, line{l.From, l.Words, l.To, l.How, l.Evidence})
			}
			return a.print(map[string]any{"items": items, "links": links})
		}
		title := func(id string) string {
			i := g.Item(id)
			if i.State == link.Excluded {
				return i.Title + " (must not be touched)"
			}
			return i.Title
		}
		for _, l := range g.Links {
			how := l.How
			if l.Evidence != "" {
				how += ", " + l.Evidence
			}
			fmt.Fprintln(a.out, link.Escape(title(l.From)+" "+l.Words+" "+title(l.To)+" ("+how+")"))
		}
		if len(g.Links) == 0 {
			a.say("Nothing is connected yet. Look up a name or scan a host first.")
		}
		return nil
	})
}

func (a *app) changes(ctx context.Context, name string) error {
	return a.with(ctx, name, func(ws *link.Workspace) error {
		t, err := ws.Timeline(ctx)
		if err != nil {
			return err
		}
		list := t.Latest()
		if a.json {
			type scan struct {
				Evidence string    `json:"evidence"`
				At       time.Time `json:"at"`
				Partial  bool      `json:"incomplete"`
			}
			type port struct {
				Port   string `json:"port"`
				Change string `json:"change"`
				Is     string `json:"is"`
				Was    string `json:"was,omitempty"`
			}
			type host struct {
				Host   string `json:"host"`
				Before scan   `json:"before"`
				After  scan   `json:"after"`
				Ports  []port `json:"ports"`
			}
			out := []host{}
			for _, c := range list {
				h := host{c.Host, scan{c.Before.ID, c.Before.At, c.Before.Partial}, scan{c.After.ID, c.After.At, c.After.Partial}, []port{}}
				for _, p := range c.Ports {
					h.Ports = append(h.Ports, port{p.Port, p.What, p.Is, p.Was})
				}
				out = append(out, h)
			}
			return a.print(map[string]any{"hosts": out})
		}
		if len(list) == 0 {
			a.say("There are no two scans of one host to compare yet.")
		}
		for i, c := range list {
			if i > 0 {
				fmt.Fprintln(a.out)
			}
			a.compared(c)
		}
		return nil
	})
}

func (a *app) compared(c link.Comparison) {
	line := func(format string, args ...any) { fmt.Fprintln(a.out, link.Escape(fmt.Sprintf(format, args...))) }
	line("%s, %s after %s", c.Host, c.After.ID, c.Before.ID)
	notes := map[string]string{}
	for _, p := range c.Ports {
		switch p.What {
		case link.NewPort:
			line("  new        %s %s", p.Port, p.Is)
		case link.DifferentPort:
			line("  different  %s %s, before: %s", p.Port, p.Is, p.Was)
		case link.MissingPort:
			line("  not seen   %s last seen as %s", p.Port, p.Is)
			notes[p.What] = link.WhyMissing
		case link.BlockedPort:
			line("  not tested %s last seen as %s", p.Port, p.Is)
			notes[p.What] = link.WhyBlocked
		}
	}
	if !c.Changed() {
		line("  nothing changed")
	}
	for _, what := range []string{link.MissingPort, link.BlockedPort} {
		if n := notes[what]; n != "" {
			line("  %s: %s", map[string]string{link.MissingPort: "Not seen", link.BlockedPort: "Not tested"}[what], n)
		}
	}
	if c.Before.Partial || c.After.Partial {
		line("  One of the two scans is incomplete.")
	}
}
