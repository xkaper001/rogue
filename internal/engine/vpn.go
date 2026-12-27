package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

// VPNRunner is the part of a runner that looks after the workspace's VPN.
type VPNRunner interface {
	Connect(runner.VPN) error
	Disconnect() error
	// WatchVPN calls f with every change. f must not wait for the runner.
	WatchVPN(f func(runner.VPNState))
	VPN() runner.VPNState
	// Lookup asks the name servers that tools use.
	Lookup(ctx context.Context, name string) (scope.Lookup, error)
}

// The workspace's settings about its VPN.
const (
	vpnSetting    = "vpn"
	withoutVPN    = "work_without_vpn" // "yes" once the operator allowed it
	vpnByHand     = "vpn_by_hand"      // "yes" to not connect when the workspace opens
	profileAs     = "profile.json"
	keyPiece      = 1500 // bytes. Some keychains take no more than about 3000
	mostVPNServer = 3    // name servers
)

const (
	// VPNUnknown is the state while there is no connection to the tools host.
	VPNUnknown = "unknown"
	// VPNIsUp is the note that comes with every new connection.
	VPNIsUp = "the VPN is connected"
)

// vpnSaved is what the workspace remembers besides the profile itself.
type vpnSaved struct {
	File  string       `json:"file"`
	Print string       `json:"print"`           // tells whether two workspaces use the same profile
	Names []netip.Addr `json:"names,omitempty"` // name servers the operator chose
	// Removed is what the profile lost. Only the first word of each line, because
	// the rest may hold a password.
	Removed []string `json:"removed,omitempty"`
	Secrets []string `json:"secrets,omitempty"` // their names in the keychain
	Lifted  bool     `json:"-"`
	ByHand  bool     `json:"-"`
}

// VPN is the workspace's VPN and how it is doing.
type VPN struct {
	File    string
	Print   string
	Profile vpn.Profile
	Names   []netip.Addr // the chosen name servers
	Removed []string     // the first word of each line that was left out
	Lifted  bool         // the operator allowed working without it
	ByHand  bool         // it does not connect when the workspace opens
	Login   string       // the user name, if one is saved
	Asks    bool         // it needs a user name and password that are not saved
	State   runner.VPNState
}

// Holds reports whether nothing may start because of the VPN.
func (v *VPN) Holds() bool { return v != nil && !v.Lifted && v.State.State != runner.VPNUp }

func (e *Engine) vpnFolder() string { return filepath.Join(e.c.Dir(), ".rogue", "vpn") }

// loadVPN reads the settings when the workspace opens.
func (e *Engine) loadVPN(ctx context.Context) error {
	text, err := e.c.Setting(ctx, vpnSetting)
	if err != nil || text == "" {
		return err
	}
	var s vpnSaved
	if err := json.Unmarshal([]byte(text), &s); err != nil {
		return fmt.Errorf("the VPN of this workspace: %w", err)
	}
	lifted, err1 := e.c.Setting(ctx, withoutVPN)
	byHand, err2 := e.c.Setting(ctx, vpnByHand)
	s.Lifted, s.ByHand = lifted == "yes", byHand == "yes"
	e.gate.Lock()
	e.vpn = &s
	e.gate.Unlock()
	return errors.Join(err1, err2)
}

func (e *Engine) savedVPN() *vpnSaved {
	e.gate.Lock()
	defer e.gate.Unlock()
	if e.vpn == nil {
		return nil
	}
	s := *e.vpn
	return &s
}

// onlyVPN reports whether tools may use the VPN and nothing else.
func (e *Engine) onlyVPN() bool {
	s := e.savedVPN()
	return s != nil && !s.Lifted
}

// vpnHolds reports whether nothing may start, because the VPN is not up.
func (e *Engine) vpnHolds() bool { return e.onlyVPN() && e.vpnState().State != runner.VPNUp }

// vpnState is how the VPN is doing, as far as Rogue knows.
func (e *Engine) vpnState() runner.VPNState {
	e.gate.Lock()
	r, st := e.vpnRunner, e.vpnNow
	e.gate.Unlock()
	if r == nil {
		return runner.VPNState{State: runner.VPNOff}
	}
	select {
	case <-r.(Runner).Gone():
		return runner.VPNState{State: runner.VPNOff, Reason: "the runner ended"}
	default:
	}
	if e.cutOff() { // the tunnel may be fine, but nobody can say
		st.State = VPNUnknown
	}
	return st
}

// VPN is the workspace's VPN, or nil if it has none. If its profile cannot be
// read, the rest comes with the error.
func (e *Engine) VPN() (*VPN, error) {
	s := e.savedVPN()
	if s == nil {
		return nil, nil
	}
	p, err := e.profile()
	v := &VPN{File: s.File, Print: s.Print, Profile: p, Names: s.Names, Removed: s.Removed, Lifted: s.Lifted, ByHand: s.ByHand, State: e.vpnState()}
	if p.Login {
		v.Login = e.vpnUserName()
		v.Asks = v.Login == ""
	}
	return v, err
}

func (e *Engine) profile() (p vpn.Profile, err error) {
	text, err := os.ReadFile(filepath.Join(e.vpnFolder(), profileAs))
	if err == nil {
		err = json.Unmarshal(text, &p)
	}
	if err == nil {
		err = p.Check()
	}
	if err != nil {
		err = fmt.Errorf("the saved VPN profile cannot be used, so add it again: %w", err)
	}
	return p, err
}

// AddVPN keeps a profile for this workspace, in place of any other. Its keys go
// to the keychain. From then on nothing starts unless the VPN is up.
func (e *Engine) AddVPN(ctx context.Context, file string, f *vpn.Found, names []netip.Addr) error {
	if can, why := e.opts.Gateway(); !can {
		return errors.New("a VPN runs inside the network gateway, which cannot run on this tools host: " + why + ". Use a Linux tools host for this workspace")
	}
	if len(e.Working()) > 0 {
		return errors.New("wait until nothing is working, or stop it first")
	}
	if err := errors.Join(f.Profile.Check(), goodNames(names)); err != nil {
		return err
	}
	s := &vpnSaved{File: filepath.Base(file), Print: PrintOf(f), Names: names, Secrets: slices.Sorted(maps.Keys(f.Secrets))}
	for _, r := range f.Removed {
		s.Removed = append(s.Removed, strings.TrimSpace(strings.FieldsFunc(r.Line+" ", func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })[0]))
	}
	// The old one stays in the settings until the new one is saved, so that
	// everything is held whatever goes wrong here.
	if old := e.savedVPN(); old != nil {
		s.ByHand = old.ByHand
		if err := errors.Join(e.DisconnectVPN(ctx), e.dropSecrets(old)); err != nil {
			return err
		}
	}
	e.gate.Lock()
	e.vpnUser, e.vpnRefused = "", false
	e.gate.Unlock()
	if err := e.keepProfile(f); err != nil {
		return errors.Join(err, e.dropSecrets(s))
	}
	if err := e.c.SetSetting(ctx, string(operator), withoutVPN, "no"); err != nil {
		return err
	}
	return e.saveVPN(ctx, s)
}

func (e *Engine) keepProfile(f *vpn.Found) error {
	for name, value := range f.Secrets {
		if err := e.setSecret(name, value); err != nil {
			return err
		}
	}
	text, err := json.MarshalIndent(f.Profile, "", "  ")
	if err == nil {
		err = os.MkdirAll(e.vpnFolder(), 0o700)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(e.vpnFolder(), profileAs), text, 0o600)
	}
	return err
}

// dropSecrets forgets the keys and the login of a VPN.
func (e *Engine) dropSecrets(s *vpnSaved) error {
	var errs []error
	for _, name := range append(slices.Clone(s.Secrets), vpn.User, vpn.Password) {
		errs = append(errs, e.dropSecret(name))
	}
	return errors.Join(errs...)
}

// VPNByHand says whether the VPN waits for the operator when the workspace opens.
func (e *Engine) VPNByHand(ctx context.Context, byHand bool) error {
	if e.savedVPN() == nil {
		return errNoVPN
	}
	value := "no"
	if byHand {
		value = "yes"
	}
	if err := e.c.SetSetting(ctx, string(operator), vpnByHand, value); err != nil {
		return err
	}
	e.gate.Lock()
	defer e.gate.Unlock()
	e.vpn.ByHand = byHand
	return nil
}

// VPNState is how the VPN is doing now, and whether it holds everything.
func (e *Engine) VPNState() (st runner.VPNState, holds bool) { return e.vpnState(), e.vpnHolds() }

// PrintOf is the same for the same profile, and tells nothing about its keys.
func PrintOf(f *vpn.Found) string {
	h := sha256.New()
	fmt.Fprintln(h, f.Profile.Kind, f.Profile.Servers, f.Profile.Addresses, f.Profile.Blocks["cert"], f.Secrets[vpn.User])
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func goodNames(names []netip.Addr) error {
	if len(names) > mostVPNServer {
		return fmt.Errorf("choose at most %d name servers", mostVPNServer)
	}
	return nil
}

// saveVPN saves the settings, and gives the gateway a list that fits them.
func (e *Engine) saveVPN(ctx context.Context, s *vpnSaved) error {
	text := ""
	if s != nil {
		b, err := json.Marshal(s)
		if err != nil {
			return err
		}
		text = string(b)
	}
	if err := e.c.SetSetting(ctx, string(operator), vpnSetting, text); err != nil {
		return err
	}
	e.gate.Lock()
	e.vpn = s
	e.gate.Unlock()
	e.dropTraffic()
	return e.newRules()
}

// newRules tells a gateway that runs which way out tools have now.
func (e *Engine) newRules() error {
	e.launch.Lock()
	r := e.runner
	e.launch.Unlock()
	if on, _ := e.Gateway(); r == nil || !on {
		return nil
	}
	err := e.sendScope(r)
	if errors.Is(err, runner.ErrGone) || errors.Is(err, runner.ErrAway) {
		return nil // it gets the list before anything starts
	}
	return err
}

// VPNLogin saves the user name and password.
func (e *Engine) VPNLogin(user, password string) error {
	if user == "" || password == "" || strings.ContainsAny(user+password, "\r\n") {
		return errors.New("the VPN needs a user name and a password")
	}
	if err := errors.Join(e.setSecret(vpn.User, user), e.setSecret(vpn.Password, password)); err != nil {
		return err
	}
	e.gate.Lock()
	e.vpnUser, e.vpnRefused = user, false
	e.gate.Unlock()
	return nil
}

// VPNNames chooses the name servers to ask through the VPN. None means that names
// are looked up as without a VPN. It holds from the next connection.
func (e *Engine) VPNNames(ctx context.Context, names []netip.Addr) error {
	s := e.savedVPN()
	if s == nil {
		return errNoVPN
	}
	if err := goodNames(names); err != nil {
		return err
	}
	s.Names = names
	return e.saveVPN(ctx, s)
}

var errNoVPN = errors.New("this workspace has no VPN")

// LiftVPN lets tools work without the VPN, or forbids it again.
func (e *Engine) LiftVPN(ctx context.Context, lift bool) error {
	s := e.savedVPN()
	if s == nil {
		return errNoVPN
	}
	if len(e.Working()) > 0 {
		return errors.New("wait until nothing is working, or stop it first")
	}
	value := "no"
	if lift {
		value = "yes"
	}
	if err := e.c.SetSetting(ctx, string(operator), withoutVPN, value); err != nil {
		return err
	}
	e.gate.Lock()
	e.vpn.Lifted = lift
	e.gate.Unlock()
	e.dropTraffic() // what was open went another way
	defer e.startNext()
	return e.newRules()
}

// RemoveVPN forgets the profile and its keys.
func (e *Engine) RemoveVPN(ctx context.Context) error {
	s := e.savedVPN()
	if s == nil {
		return errNoVPN
	}
	if len(e.Working()) > 0 {
		return errors.New("wait until nothing is working, or stop it first")
	}
	if err := errors.Join(e.DisconnectVPN(ctx), e.dropSecrets(s)); err != nil {
		return err
	}
	if err := os.RemoveAll(e.vpnFolder()); err != nil {
		return err
	}
	for _, name := range []string{withoutVPN, vpnByHand} {
		if err := e.c.SetSetting(ctx, string(operator), name, "no"); err != nil {
			return err
		}
	}
	return e.saveVPN(ctx, nil)
}

// ConnectVPN connects the workspace's VPN, and returns once it is up or has
// given up.
func (e *Engine) ConnectVPN(ctx context.Context) error {
	if e.savedVPN() == nil {
		return errNoVPN
	}
	e.gate.Lock()
	e.wantVPN = true
	e.gate.Unlock()
	r, err := e.getRunner(ctx)
	if err != nil {
		return err
	}
	v, ok := r.(VPNRunner)
	if on, why := r.Gateway(); !ok || !on {
		return errors.New("a VPN runs inside the network gateway, which is not running: " + why)
	}
	if e.beginVPN(v) {
		if err := e.dialVPN(ctx, v); err != nil {
			e.heardVPN(v, runner.VPNState{State: runner.VPNDown, Reason: err.Error()})
			return err
		}
	}
	err = e.awaitVPN(ctx)
	if errors.Is(err, ErrVPNLogin) {
		return errors.Join(err, e.dropSecret(vpn.User), e.dropSecret(vpn.Password))
	}
	return err
}

// beginVPN claims the next attempt to connect. It says no if the VPN is up, or if
// someone else is trying.
func (e *Engine) beginVPN(v VPNRunner) bool {
	e.gate.Lock()
	defer e.gate.Unlock()
	switch e.vpnNow.State {
	case "", runner.VPNOff, runner.VPNDown:
		if e.vpnRunner == v && e.vpn != nil {
			e.vpnNow = runner.VPNState{State: runner.VPNConnecting, Since: e.opts.Now()}
			return true
		}
	}
	return false
}

// vpnUserName asks the keychain once, because screens want it often.
func (e *Engine) vpnUserName() string {
	e.gate.Lock()
	name, refused := e.vpnUser, e.vpnRefused
	e.gate.Unlock()
	if refused {
		return ""
	}
	if name == "" {
		name, _ = e.secret(vpn.User) // without it, Rogue asks
		e.gate.Lock()
		e.vpnUser = name
		e.gate.Unlock()
	}
	return name
}

func (e *Engine) loginRefused() bool {
	e.gate.Lock()
	defer e.gate.Unlock()
	return e.vpnRefused
}

// dialVPN asks the runner to connect.
func (e *Engine) dialVPN(ctx context.Context, v VPNRunner) error {
	s := e.savedVPN()
	if s == nil {
		return errNoVPN
	}
	p, err := e.profile()
	if err != nil {
		return err
	}
	if p.Login && e.loginRefused() {
		return ErrVPNLogin
	}
	order := runner.VPN{Profile: p, Secrets: vpn.Secrets{}, Names: s.Names}
	need := slices.Clone(p.Secret)
	if p.Login {
		need = append(need, vpn.User, vpn.Password)
	}
	for _, name := range need {
		value, err := e.secret(name)
		if err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return err
		}
		if value == "" {
			if name == vpn.User || name == vpn.Password {
				return ErrVPNLogin
			}
			return fmt.Errorf("the keychain no longer has the VPN's %s, so add the profile again", strings.ReplaceAll(name, "-", " "))
		}
		order.Secrets[name] = value
	}
	if order.Profile.Servers, order.Servers, err = e.vpnServers(ctx, p); err != nil {
		return err
	}
	return v.Connect(order)
}

// ErrVPNLogin means that the VPN needs a user name and password first.
var ErrVPNLogin = errors.New("the VPN needs your user name and password")

// vpnServers looks up where the VPN connects to, from this computer. OpenVPN can
// do with those that have an address. In a WireGuard profile each is needed.
func (e *Engine) vpnServers(ctx context.Context, p vpn.Profile) (servers []vpn.Server, at []netip.AddrPort, err error) {
	for _, s := range p.Servers {
		a, addrErr := netip.ParseAddr(s.Host)
		if addrErr != nil {
			limit, cancel := context.WithTimeout(ctx, lookupTime)
			l, lookErr := e.opts.Resolver.Lookup(limit, s.Host)
			cancel()
			if lookErr == nil && len(l.Addrs) == 0 {
				lookErr = errors.New("it has no address")
			}
			if lookErr != nil {
				err = fmt.Errorf("the VPN's server %s cannot be found: %w", s.Host, lookErr)
				if p.Kind == vpn.WireGuard {
					return nil, nil, err
				}
				continue
			}
			a = l.Addrs[0]
			if i := slices.IndexFunc(l.Addrs, netip.Addr.Is4); i >= 0 {
				a = l.Addrs[i]
			}
		}
		servers, at = append(servers, s), append(at, netip.AddrPortFrom(a, s.Port))
	}
	if len(at) == 0 {
		return nil, nil, err
	}
	return servers, at, nil
}

// awaitVPN waits until the VPN is up, and says why if that will not happen.
func (e *Engine) awaitVPN(ctx context.Context) error {
	for {
		e.gate.Lock()
		changed := e.vpnChanged
		e.gate.Unlock()
		switch st := e.vpnState(); st.State {
		case runner.VPNUp:
			return nil
		case runner.VPNConnecting, runner.VPNRetrying:
		case VPNUnknown:
			return runner.ErrAway
		default:
			if st.Login {
				return ErrVPNLogin
			}
			return errors.New("the VPN is not connected: " + cmp.Or(st.Reason, "it was disconnected"))
		}
		select {
		case <-changed:
		case <-time.After(time.Second): // the runner may have ended
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// DisconnectVPN stops the VPN, and returns once it is down. What is waiting stays
// on hold.
func (e *Engine) DisconnectVPN(ctx context.Context) error {
	e.gate.Lock()
	e.wantVPN = false
	r := e.vpnRunner
	e.gate.Unlock()
	switch e.vpnState().State {
	case runner.VPNOff, runner.VPNDown:
		return nil
	}
	if err := r.Disconnect(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for e.vpnState().State != runner.VPNOff {
		select {
		case <-ctx.Done():
			return errors.New("the tools host has not confirmed that the VPN is down")
		case <-time.After(20 * time.Millisecond):
		}
	}
	return nil
}

// watchVPN starts listening to a new runner. The caller holds e.launch.
func (e *Engine) watchVPN(r Runner) {
	v, ok := r.(VPNRunner)
	if !ok {
		return
	}
	e.gate.Lock()
	e.vpnRunner, e.vpnNow = v, v.VPN()
	want := e.wantVPN && e.vpn != nil
	e.gate.Unlock()
	v.WatchVPN(func(st runner.VPNState) { e.heardVPN(v, st) })
	st := v.VPN()
	if e.heardVPN(v, st); st.State == runner.VPNUp { // it stayed up while Rogue was away
		e.background(e.startNext)
	}
	// The one before had a VPN, so this one gets it too.
	if want && e.beginVPN(v) {
		e.background(func() {
			if err := e.dialVPN(e.ctx, v); err != nil {
				e.heardVPN(v, runner.VPNState{State: runner.VPNDown, Reason: err.Error(), Login: errors.Is(err, ErrVPNLogin)})
			}
		})
	}
}

// heardVPN notes a change. The runner waits for this to return.
func (e *Engine) heardVPN(from VPNRunner, st runner.VPNState) {
	e.gate.Lock()
	if e.vpnRunner != from {
		e.gate.Unlock()
		return
	}
	was := e.vpnNow.State
	e.vpnNow = st
	e.vpnRefused = e.vpnRefused || st.Login // never send a wrong password twice
	if e.vpnChanged != nil {
		close(e.vpnChanged)
	}
	e.vpnChanged = make(chan struct{})
	e.gate.Unlock()
	if was == st.State {
		return
	}
	note := ""
	switch {
	case st.State == runner.VPNUp:
		note = VPNIsUp
	case st.State == runner.VPNRetrying:
		note = "the VPN dropped. What ran was stopped, nothing new starts, and Rogue tries to connect again"
	case st.State == runner.VPNDown:
		note = "the VPN is not connected: " + st.Reason
	}
	e.background(func() {
		e.emit(Event{Note: note})
		if st.State == runner.VPNUp {
			e.startNext()
			e.mendLater()
		}
	})
}

// resolver is who to ask about names. Names inside a client's network are never
// sent to anyone outside it.
func (e *Engine) resolver() Resolver {
	if s := e.savedVPN(); s == nil || s.Lifted || len(s.Names) == 0 {
		return e.opts.Resolver
	}
	return throughVPN{e}
}

type throughVPN struct{ e *Engine }

func (t throughVPN) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	if t.e.vpnState().State != runner.VPNUp {
		return scope.Lookup{}, errors.New("names are looked up through the VPN, which is not connected")
	}
	t.e.gate.Lock()
	r := t.e.vpnRunner
	t.e.gate.Unlock()
	return r.Lookup(ctx, name)
}

// Lookup finds the addresses of a name, for the operator to confirm.
func (e *Engine) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	return Options{Resolver: e.resolver()}.Lookup(ctx, name)
}

func (e *Engine) secretName(name string) string { return e.c.ID() + "/vpn/" + name }

// setSecret keeps a value in the keychain, in pieces, because some keychains take
// only short ones.
func (e *Engine) setSecret(name, value string) error {
	if err := e.dropSecret(name); err != nil {
		return err
	}
	for i := 0; ; i++ {
		n := min(len(value), keyPiece)
		if err := keyring.Set(keychainService, e.secretName(name)+"/"+strconv.Itoa(i), value[:n]); err != nil {
			return fmt.Errorf("saving to the keychain: %w", err)
		}
		if value = value[n:]; value == "" {
			return nil
		}
	}
}

func (e *Engine) secret(name string) (string, error) {
	var b strings.Builder
	for i := 0; ; i++ {
		piece, err := keyring.Get(keychainService, e.secretName(name)+"/"+strconv.Itoa(i))
		if errors.Is(err, keyring.ErrNotFound) && i > 0 {
			return b.String(), nil
		} else if err != nil {
			return "", fmt.Errorf("reading the keychain: %w", err)
		}
		b.WriteString(piece)
	}
}

func (e *Engine) dropSecret(name string) error {
	for i := 0; ; i++ {
		err := keyring.Delete(keychainService, e.secretName(name)+"/"+strconv.Itoa(i))
		if errors.Is(err, keyring.ErrNotFound) {
			return nil
		} else if err != nil {
			return fmt.Errorf("the keychain: %w", err)
		}
	}
}
