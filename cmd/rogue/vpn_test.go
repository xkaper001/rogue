package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// vpnRunner is a runner whose VPN always works.
type vpnRunner struct {
	fakeRunner
	orders []runner.VPN
	state  runner.VPNState
	tell   func(runner.VPNState)
}

func (*vpnRunner) Gateway() (bool, string) { return true, "" }
func (v *vpnRunner) Connect(o runner.VPN) error {
	v.orders = append(v.orders, o)
	v.state = runner.VPNState{State: runner.VPNUp, Addresses: []netip.Addr{netip.MustParseAddr("10.9.0.2")}, Reaches: o.Profile.Routes}
	v.tell(v.state)
	return nil
}
func (v *vpnRunner) Disconnect() error {
	v.state = runner.VPNState{State: runner.VPNOff}
	v.tell(v.state)
	return nil
}
func (v *vpnRunner) WatchVPN(f func(runner.VPNState)) { v.tell = f }
func (v *vpnRunner) VPN() runner.VPNState             { return v.state }
func (v *vpnRunner) Lookup(context.Context, string) (scope.Lookup, error) {
	return scope.Lookup{}, nil
}

func TestVPNCommands(t *testing.T) {
	s := newShell(t)
	s.workspace()
	v := &vpnRunner{fakeRunner: fakeRunner{output: scan}}
	rogue := func(ctx context.Context, args ...string) (string, string, error) {
		var out, errs bytes.Buffer
		a := &app{in: bufio.NewReader(strings.NewReader("")), out: &out, err: &errs}
		a.opts = engine.Options{OS: "linux", Resolver: names{"vpn.lab.test": "192.0.2.9"}, ToolsHost: func() []netip.Addr { return nil },
			Launch: func(context.Context) (engine.Runner, error) { v.state = runner.VPNState{}; return v, nil }}
		cmd := a.command()
		cmd.SetArgs(args)
		err := cmd.ExecuteContext(ctx)
		return out.String(), errs.String(), err
	}
	if _, _, err := rogue(s.ctx, "vpn", "acme", "status"); err == nil || !strings.Contains(err.Error(), "has no VPN") {
		t.Errorf("%v", err)
	}
	for _, args := range [][]string{{"add"}, {"connect", "x"}, {"start"}} {
		if _, _, err := rogue(s.ctx, append([]string{"vpn", "acme"}, args...)...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(slices.Repeat([]byte{b}, 32)) }
	file := filepath.Join(t.TempDir(), "lab.conf")
	text := "[Interface]\nPrivateKey = " + key(0x48) + "\nAddress = 10.9.0.2/24\nPostUp = /bin/x\nDNS = 10.0.0.2\n[Peer]\nPublicKey = " + key(9) + "\nAllowedIPs = 10.0.0.0/24\nEndpoint = vpn.lab.test:51820\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, errs, err := rogue(s.ctx, "vpn", "acme", "add", file)
	if err != nil {
		t.Fatal(err)
	}
	has(t, errs, "WireGuard to vpn.lab.test", "PostUp = /bin/x", "add --name-server", "nothing in this workspace runs unless the VPN is up")
	if len(v.orders) != 0 {
		t.Fatal("adding it connected it")
	}
	out, _, err := rogue(s.ctx, "vpn", "acme", "status", "--json")
	var got VPNStatus
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || got.State != "off" || !got.Required || got.File != "lab.conf" {
		t.Errorf("%s, %v", out, err)
	}

	// Running something connects it first.
	if _, errs, err := rogue(s.ctx, "run", "acme", "service_scan", "10.0.0.5"); err != nil || len(v.orders) != 1 || len(v.starts) != 1 {
		t.Fatalf("%v, %d orders, %d starts\n%s", err, len(v.orders), len(v.starts), errs)
	}
	if v.starts[0].Allow == nil || !v.starts[0].Allow.Scope.OnlyVPN {
		t.Error("the tool could leave without the VPN")
	}
	ctx, cancel := context.WithTimeout(s.ctx, time.Second)
	defer cancel()
	out, errs, err = rogue(ctx, "vpn", "acme", "connect")
	if err != nil {
		t.Fatal(err)
	}
	has(t, out, "10.9.0.2", "10.0.0.0/24", "lab.conf, WireGuard")
	has(t, errs, "does not put something in scope", "Ctrl-C")
	if v.state.State != runner.VPNOff {
		t.Errorf("it is still %s", v.state.State)
	}
}
