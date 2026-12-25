package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/vpn"
)

// VPN is the VPN of a workspace, without how it is doing.
type VPN struct {
	File, Kind string
	Servers    []string
	Removed    []string // the first word of each line that was left out
	Lifted     bool     // tools may work without it
	ByHand     bool     // it does not connect when the workspace opens
	NeedsLogin bool
	Login      string // the saved user name
	Asks       bool   // it needs a user name and password first
	Names      []string
}

// The states of a VPN, in words.
const (
	VPNOff        = "not connected"
	VPNConnecting = "connecting"
	VPNUp         = "connected"
	VPNRetrying   = "dropped, trying again"
	VPNDown       = "gave up"
	VPNUnknown    = "unknown"
)

// VPNIsUp is the note that comes with every new connection.
const VPNIsUp = engine.VPNIsUp

// VPNState is how it is doing now.
type VPNState struct {
	State, Reason string
	Up            bool
	Trying        bool
	Holds         bool // nothing starts until it is up
	Since         time.Time
	Address       string   // this side's
	Reaches       []string // information, never scope
	Offered       []string // name servers
	Log           []string
}

func texts[T fmt.Stringer](in []T) (out []string) {
	for _, x := range in {
		out = append(out, x.String())
	}
	return out
}

func (w *Workspace) vpn() (*VPN, error) {
	v, err := w.e.VPN()
	if v == nil {
		return nil, err
	}
	if err != nil { // the workspace still opens, so that the file can be added again
		return &VPN{File: v.File, Kind: "cannot be read, so add the file again", Lifted: v.Lifted, ByHand: true, Names: texts(v.Names)}, nil
	}
	return &VPN{File: v.File, Kind: v.Profile.Kind.String(), Servers: texts(v.Profile.Servers), Removed: v.Removed, Lifted: v.Lifted, ByHand: v.ByHand,
		NeedsLogin: v.Profile.Login, Login: v.Login, Asks: v.Asks, Names: texts(v.Names)}, nil
}

// VPNNow is how the VPN is doing. It never waits for anything.
func (w *Workspace) VPNNow() VPNState {
	st, holds := w.e.VPNState()
	return vpnState(st, holds)
}

func vpnState(st runner.VPNState, holds bool) VPNState {
	out := VPNState{Reason: st.Reason, Holds: holds, Since: st.Since, Address: strings.Join(texts(st.Addresses), ", "), Reaches: texts(st.Reaches), Offered: texts(st.Names), Log: st.Log}
	switch st.State {
	case runner.VPNUp:
		out.State, out.Up = VPNUp, true
	case runner.VPNConnecting:
		out.State, out.Trying = VPNConnecting, true
	case runner.VPNRetrying:
		out.State, out.Trying = VPNRetrying, true
	case runner.VPNDown:
		out.State = VPNDown
	case engine.VPNUnknown:
		out.State = VPNUnknown
	default:
		out.State = VPNOff
	}
	return out
}

// VPNFile is a profile that was read and not yet kept.
type VPNFile struct {
	File, Kind string
	Servers    []string
	Removed    []string // whole lines, to show once
	Programs   int      // how many of those could run something
	Login      bool
	Names      []string // name servers in the file
	Same       []string // other workspaces with the same profile

	found *vpn.Found
}

// ReadVPN reads a profile, and the certificates beside it. It changes nothing.
func (a *App) ReadVPN(file, workspace string) (*VPNFile, error) {
	name, err := path(file)
	if err != nil {
		return nil, err
	}
	text, err := readSmall(name)
	if err != nil {
		return nil, err
	}
	f, err := vpn.Read(text, func(beside string) ([]byte, error) {
		if !filepath.IsAbs(beside) {
			beside = filepath.Join(filepath.Dir(name), beside)
		}
		return readSmall(beside)
	})
	if err != nil {
		return nil, err
	}
	out := &VPNFile{File: filepath.Base(name), Kind: f.Profile.Kind.String(), Servers: texts(f.Profile.Servers), Login: f.Profile.Login, Names: texts(f.Profile.Names), found: f}
	for _, r := range f.Removed {
		out.Removed = append(out.Removed, r.Line)
		if r.Runs {
			out.Programs++
		}
	}
	a.files.Lock()
	defer a.files.Unlock()
	var known []recent
	if err := readFile(recentFile, &known); err != nil {
		return nil, err
	}
	for _, k := range known {
		if k.VPN == engine.PrintOf(f) && k.Folder != workspace {
			out.Same = append(out.Same, filepath.Base(k.Folder))
		}
	}
	return out, nil
}

// readSmall reads a text file that the operator named.
func readSmall(name string) ([]byte, error) {
	f, err := os.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("there is no file at " + name)
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, cmp.Or(err, errors.New(name+" is not a file"))
	}
	return io.ReadAll(io.LimitReader(f, vpn.MaxFile+1))
}

// ParseNames reads the addresses of name servers.
func ParseNames(list []string) (out []netip.Addr, err error) {
	for _, s := range list {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%s is not the address of a name server", s)
		}
		out = append(out, a)
	}
	return out, nil
}

// AddVPN keeps a profile for this workspace. names are the name servers to ask
// through it, if any. It connects to nothing.
func (w *Workspace) AddVPN(ctx context.Context, f *VPNFile, names []string, user, password string) error {
	servers, err := ParseNames(names)
	if err != nil {
		return err
	}
	return w.a.KeepVPN(ctx, w.e, w.folder, f, servers, user, password)
}

// KeepVPN does the same for the command line.
func (a *App) KeepVPN(ctx context.Context, e *engine.Engine, folder string, f *VPNFile, names []netip.Addr, user, password string) error {
	if err := e.AddVPN(ctx, f.File, f.found, names); err != nil {
		return err
	}
	if f.Login {
		if err := e.VPNLogin(user, password); err != nil {
			return err
		}
	}
	return a.remember(folder, func(r *recent) { r.VPN = engine.PrintOf(f.found) })
}

// ConnectVPN returns once the VPN is up, or says why it is not.
func (w *Workspace) ConnectVPN(ctx context.Context) error { return w.e.ConnectVPN(ctx) }

// DisconnectVPN returns once it is down. What waits stays on hold.
func (w *Workspace) DisconnectVPN(ctx context.Context) error { return w.e.DisconnectVPN(ctx) }

// NeedsVPNLogin reports whether connecting failed because of the user name or
// password.
func NeedsVPNLogin(err error) bool { return errors.Is(err, engine.ErrVPNLogin) }

// VPNLogin saves the user name and password in the keychain.
func (w *Workspace) VPNLogin(_ context.Context, user, password string) error {
	return w.e.VPNLogin(user, password)
}

// VPNNames chooses the name servers to ask through the VPN, or none.
func (w *Workspace) VPNNames(ctx context.Context, names []string) error {
	servers, err := ParseNames(names)
	if err != nil {
		return err
	}
	return w.e.VPNNames(ctx, servers)
}

// LiftVPN lets tools work without the VPN, or not. The case keeps a record.
func (w *Workspace) LiftVPN(ctx context.Context, lift bool) error { return w.e.LiftVPN(ctx, lift) }

// VPNByHand says whether the VPN waits for the operator when Rogue opens the
// workspace.
func (w *Workspace) VPNByHand(ctx context.Context, byHand bool) error {
	return w.e.VPNByHand(ctx, byHand)
}

// RemoveVPN forgets the profile and its keys.
func (w *Workspace) RemoveVPN(ctx context.Context) error {
	if err := w.e.RemoveVPN(ctx); err != nil {
		return err
	}
	return w.a.remember(w.folder, func(r *recent) { r.VPN = "" })
}

// ConnectsVPN reports whether opening the workspace should connect its VPN. It
// never does before the operator agreed to use the tools host.
func (w *Workspace) ConnectsVPN(ctx context.Context) bool {
	v, err := w.vpn()
	if err != nil || v == nil || v.ByHand || v.Lifted || v.Asks || w.VPNNow().Up {
		return false
	}
	q, err := w.HostQuestion(ctx)
	return err == nil && q == ""
}

// VPNDraft is what was answered so far about a VPN that is being added. It never
// holds the password.
type VPNDraft struct {
	File  string   `json:"file,omitempty"`
	Names []string `json:"names,omitempty"`
	User  string   `json:"user,omitempty"`
	Step  string   `json:"step,omitempty"`
}

const vpnDraftSetting = "vpn-draft.json"

func (w *Workspace) vpnDraftFile() string { return filepath.Join(w.folder, ".rogue", vpnDraftSetting) }

// VPNDraft returns the answers from an earlier time, if there are any.
func (w *Workspace) VPNDraft() (d VPNDraft, err error) {
	err = readAt(w.vpnDraftFile(), &d)
	return d, err
}

// KeepVPNDraft keeps the answers. An empty draft forgets them.
func (w *Workspace) KeepVPNDraft(d VPNDraft) error {
	if d.File == "" && len(d.Names) == 0 && d.User == "" {
		if err := os.Remove(w.vpnDraftFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAt(w.vpnDraftFile(), d)
}
