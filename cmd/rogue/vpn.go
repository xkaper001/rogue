package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	link "github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
)

func (a *app) vpnCommand() *cobra.Command {
	var names []string
	cmd := &cobra.Command{
		Use: "vpn <workspace> add <file> | connect | status | disconnect", Short: "Use a VPN in one workspace", Args: cobra.RangeArgs(2, 3),
		Long: `Use a VPN in one workspace.

  add <file>   keep an OpenVPN or WireGuard file for this workspace
  connect      connect, say what it reaches, and stay until you press Ctrl-C
  status       show the VPN of this workspace
  disconnect   disconnect it on the tools host

Once a workspace has a VPN, nothing in it runs unless the VPN is up. "rogue run"
connects it first.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if (args[1] == "add") != (len(args) == 3) {
				return errors.New("say: rogue vpn <workspace> add <file>, or one of connect, status and disconnect")
			}
			if args[1] != "add" && len(names) > 0 {
				return errors.New("--name-server is only for add")
			}
			does := map[string]func(context.Context, *engine.Engine) error{
				"add":     func(ctx context.Context, e *engine.Engine) error { return a.addVPN(ctx, e, args[2], names) },
				"connect": a.stayConnected, "status": a.vpnStatus, "disconnect": a.disconnectVPN,
			}[args[1]]
			if does == nil {
				return fmt.Errorf("%q is not add, connect, status or disconnect", args[1])
			}
			return a.withWorkspace(cmd.Context(), args[0], does)
		},
	}
	cmd.Flags().StringArrayVar(&names, "name-server", nil, "with add: look names up at this address, through the VPN")
	return cmd
}

func (a *app) withWorkspace(ctx context.Context, name string, f func(context.Context, *engine.Engine) error) (err error) {
	e, err := a.open(ctx, name, func(ev engine.Event) {
		if ev.Note != "" && ev.Action == 0 {
			a.say("Note: %s", link.Escape(ev.Note))
		}
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, e.Close()) }()
	return f(ctx, e)
}

func (a *app) addVPN(ctx context.Context, e *engine.Engine, file string, names []string) error {
	servers, err := link.ParseNames(names)
	if err != nil {
		return err
	}
	f, err := a.link().ReadVPN(file, e.Case().Dir())
	if err != nil {
		return err
	}
	a.say("%s to %s", f.Kind, link.Escape(strings.Join(f.Servers, ", ")))
	if len(f.Removed) > 0 {
		a.say("Rogue leaves these lines out, because it does not need them or they could run programs:")
		for _, line := range f.Removed {
			a.say("  %s", link.Escape(line))
		}
	}
	if len(f.Same) > 0 {
		a.say("The workspace %s has the same VPN. Some servers allow one connection at a time.", link.Escape(strings.Join(f.Same, ", ")))
	}
	if len(names) == 0 && len(f.Names) > 0 {
		a.say("The file names %s as its name server. To use it, add --name-server.", strings.Join(f.Names, ", "))
	}
	var user, password string
	if f.Login {
		if user, password, err = a.vpnLogin(ctx); err != nil {
			return err
		}
	}
	if err := a.link().KeepVPN(ctx, e, e.Case().Dir(), f, servers, user, password); err != nil {
		return err
	}
	a.say("Added. From now on nothing in this workspace runs unless the VPN is up.")
	return nil
}

func (a *app) vpnLogin(ctx context.Context) (user, password string, err error) {
	if user, err = a.ask(ctx, "User name for the VPN:"); err != nil {
		return "", "", err
	}
	password, err = a.hidden(ctx, "Password:")
	return user, password, err
}

// hidden asks for something the terminal must not show.
func (a *app) hidden(ctx context.Context, question string) (string, error) {
	if !a.terminal {
		return "", errNobody
	}
	stty := func(how string) error {
		c := exec.Command("stty", how)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if err := stty("-echo"); err != nil {
		return "", fmt.Errorf("the terminal would show the password, so nothing was asked: %w", err)
	}
	defer func() { _ = stty("echo"); a.say("") }()
	return a.line(ctx, question)
}

// connectVPN connects if the workspace has a VPN that must be up.
func (a *app) connectVPN(ctx context.Context, e *engine.Engine) error {
	v, err := e.VPN()
	if err != nil || !v.Holds() {
		return err
	}
	for range 3 {
		if v.Asks {
			if !a.terminal {
				return fmt.Errorf("the VPN needs your user name and password. %w", errNobody)
			}
			user, password, err := a.vpnLogin(ctx)
			if err != nil {
				return err
			}
			if err := e.VPNLogin(user, password); err != nil {
				return err
			}
		}
		a.say("Connecting the VPN...")
		if err = e.ConnectVPN(ctx); !errors.Is(err, engine.ErrVPNLogin) {
			return err
		}
		a.say("The server did not accept that user name or password.")
		v.Asks = true
	}
	return err
}

func (a *app) stayConnected(ctx context.Context, e *engine.Engine) error {
	v, err := e.VPN()
	if err != nil {
		return err
	}
	if v == nil {
		return errNoVPN
	}
	if err := a.agreeHost(ctx, e); err != nil {
		return err
	}
	if v.Lifted { // connectVPN would leave it off
		if err := e.ConnectVPN(ctx); err != nil {
			return err
		}
	} else if err := a.connectVPN(ctx, e); err != nil {
		return err
	}
	if err := a.vpnStatus(ctx, e); err != nil {
		return err
	}
	a.say("Press Ctrl-C to disconnect.")
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return e.DisconnectVPN(context.WithoutCancel(ctx))
		case <-tick.C:
			if st, _ := e.VPNState(); st.State == runner.VPNDown || st.State == runner.VPNOff {
				return errors.New("the VPN is not connected any more: " + st.Reason)
			}
		}
	}
}

var errNoVPN = errors.New("this workspace has no VPN. Add one with: rogue vpn <workspace> add <file>")

// VPNStatus is what "rogue vpn status --json" writes.
type VPNStatus struct {
	File        string   `json:"file"`
	Kind        string   `json:"kind"`
	Servers     []string `json:"servers"`
	State       string   `json:"state"`
	Reason      string   `json:"reason,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	Reaches     []string `json:"reaches,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
	Offered     []string `json:"offered_name_servers,omitempty"`
	Required    bool     `json:"required"` // nothing runs without it
}

func words[T fmt.Stringer](in []T) (out []string) {
	for _, x := range in {
		out = append(out, x.String())
	}
	return out
}

func (a *app) vpnStatus(_ context.Context, e *engine.Engine) error {
	v, err := e.VPN()
	if err != nil {
		return err
	}
	if v == nil {
		return errNoVPN
	}
	s := VPNStatus{File: v.File, Kind: v.Profile.Kind.String(), Servers: words(v.Profile.Servers), State: v.State.State, Reason: v.State.Reason, Addresses: words(v.State.Addresses),
		Reaches: words(v.State.Reaches), NameServers: words(v.Names), Offered: words(v.State.Names), Required: !v.Lifted}
	if a.json {
		return a.print(s)
	}
	line := func(name, value string) {
		if value != "" {
			fmt.Fprintf(a.out, "%-13s %s\n", name, link.Escape(value))
		}
	}
	line("File", s.File+", "+s.Kind)
	line("Server", strings.Join(s.Servers, ", "))
	line("State", s.State)
	line("Why", s.Reason)
	line("Your address", strings.Join(s.Addresses, ", "))
	line("Reaches", strings.Join(s.Reaches, ", "))
	line("Names", strings.Join(s.NameServers, ", "))
	if len(s.Offered) > 0 && !slices.Equal(s.Offered, s.NameServers) {
		line("Offers names", strings.Join(s.Offered, ", "))
	}
	if len(s.Reaches) > 0 {
		a.say("Being reachable does not put something in scope.")
	}
	if !s.Required {
		a.say("You allowed tools to run without this VPN.")
	}
	return nil
}

func (a *app) disconnectVPN(ctx context.Context, e *engine.Engine) error {
	if v, err := e.VPN(); err != nil {
		return err
	} else if v == nil {
		return errNoVPN
	}
	if err := e.DisconnectVPN(ctx); err != nil {
		return err
	}
	a.say("The VPN is not connected.")
	return nil
}
