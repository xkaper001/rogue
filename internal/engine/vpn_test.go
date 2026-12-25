package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

// madeUpVPN is the VPN of a made-up runner. A test says how it is doing.
type madeUpVPN struct {
	mu     sync.Mutex
	orders []runner.VPN
	state  runner.VPNState
	tell   func(runner.VPNState)
	answer string // the state right after Connect
	asked  []string
}

func (m *madeUpVPN) is(st runner.VPNState) {
	m.mu.Lock()
	m.state = st
	f := m.tell
	m.mu.Unlock()
	if f != nil {
		f(st)
	}
}

func (m *madeUpVPN) Connect(v runner.VPN) error {
	m.mu.Lock()
	m.orders = append(m.orders, v)
	answer := m.answer
	m.mu.Unlock()
	go func() {
		m.is(runner.VPNState{State: runner.VPNConnecting})
		if answer != "" {
			m.is(runner.VPNState{State: answer, Reason: "because", Login: answer == runner.VPNDown})
		}
	}()
	return nil
}

func (m *madeUpVPN) Disconnect() error {
	go m.is(runner.VPNState{State: runner.VPNOff})
	return nil
}

func (m *madeUpVPN) VPN() runner.VPNState { m.mu.Lock(); defer m.mu.Unlock(); return m.state }

func (m *madeUpVPN) WatchVPN(f func(runner.VPNState)) { m.mu.Lock(); defer m.mu.Unlock(); m.tell = f }

func (m *madeUpVPN) Lookup(_ context.Context, name string) (scope.Lookup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.asked = append(m.asked, name)
	return scope.Lookup{Addrs: addrs("10.0.0.10")}, nil
}

func (m *madeUpVPN) count() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.orders) }

func someKey(b byte, n int) string {
	return base64.StdEncoding.EncodeToString(slices.Repeat([]byte{b}, n))
}

// openVPNProfile needs a login, and has a key too long for one keychain entry.
func openVPNProfile(t *testing.T) *vpn.Found {
	t.Helper()
	block := func(kind string, b byte, n int) string {
		return "-----BEGIN " + kind + "-----\n" + someKey(b, n) + "\n-----END " + kind + "-----\n"
	}
	f, err := vpn.Read([]byte("client\ndev tun\nremote vpn.lab.test 1194\nremote gone.lab.test 1194\nauth-user-pass\nup /bin/x\n<ca>\n"+block("CERTIFICATE", 1, 30)+"</ca>\n<key>\n"+block("PRIVATE "+"KEY", 2, 3000)+"</key>\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func newVPNWorld(t *testing.T) *remoteWorld {
	t.Helper()
	w := newRemoteWorld(t)
	w.h.hold = false
	w.dns.names["vpn.lab.test"] = scope.Lookup{Addrs: addrs("2001:db8::9", "192.0.2.9")}
	if err := errors.Join(w.AddVPN(ctx, "/home/me/lab.ovpn", openVPNProfile(t), nil), w.VPNLogin("ana", "hunter2-secret")); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestNothingRunsWithoutTheVPN(t *testing.T) {
	w := newVPNWorld(t)
	v, err := w.VPN()
	if !slices.Equal(v.Removed, []string{"up"}) {
		t.Errorf("removed %q", v.Removed)
	}
	if err != nil || v.File != "lab.ovpn" || v.Login != "ana" || v.Asks || !v.Holds() || v.State.State != runner.VPNOff {
		t.Fatalf("%+v, %v", v, err)
	}
	p, err := w.Propose(ctx, command("nmap 10.0.0.5"))
	if err != nil || !slices.ContainsFunc(p.Warnings, func(s string) bool { return strings.Contains(s, "VPN is not connected") }) {
		t.Fatalf("%+v, %v", p, err)
	}
	if w.h.started() != 0 {
		t.Fatal("it ran without the VPN")
	}
	w.h.vpn.answer = runner.VPNUp
	if err := w.ConnectVPN(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := w.Wait(ctx, p.ID)
	if err != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v", a, err)
	}
	o := w.h.vpn.orders[0]
	if want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:1194")}; !slices.Equal(o.Servers, want) || len(o.Profile.Servers) != 1 {
		t.Errorf("connects to %v", o.Servers)
	}
	if o.Secrets[vpn.User] != "ana" || o.Secrets[vpn.Password] != "hunter2-secret" || !strings.Contains(o.Secrets["key"], someKey(2, 3000)[:60]) {
		t.Error("the keys did not arrive as they were")
	}
	w.h.mu.Lock()
	for id, st := range w.h.starts {
		if st.Allow != nil && !st.Allow.Scope.OnlyVPN {
			t.Errorf("%s may leave without the VPN", id)
		}
	}
	for _, a := range w.h.allowed {
		if !a.Scope.OnlyVPN {
			t.Errorf("a list lets tools leave without the VPN: %+v", a)
		}
	}
	n := len(w.h.starts)
	w.h.mu.Unlock()

	// It drops: nothing starts, and what waited goes on once it is back.
	w.h.vpn.is(runner.VPNState{State: runner.VPNRetrying})
	until(t, "the note", func() bool { return w.noted("the VPN dropped") })
	p, err = w.Propose(ctx, command("nmap 10.0.0.6"))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.h.started(); got != n {
		t.Fatal("it ran while the VPN was down")
	}
	w.h.vpn.is(runner.VPNState{State: runner.VPNUp})
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v", a, err)
	}
	if err := w.DisconnectVPN(ctx); err != nil {
		t.Fatal(err)
	}
	// Only the operator can lift it, and only while nothing waits.
	if err := w.LiftVPN(ctx, true); err != nil {
		t.Fatal(err)
	}
	p, err = w.Propose(ctx, command("nmap 10.0.0.7"))
	if a, werr := w.Wait(ctx, p.ID); err != nil || werr != nil || a.State != casefile.StateDone {
		t.Fatalf("%+v, %v, %v", a, err, werr)
	}
	w.h.mu.Lock()
	if last := w.h.allowed[len(w.h.allowed)-1]; last.Scope.OnlyVPN {
		t.Error("the gateway still holds everything to the VPN")
	}
	w.h.mu.Unlock()
}

// Choosing another file must not open the normal network, not even for a moment or
// when it goes wrong.
func TestAnotherVPNFileThatFails(t *testing.T) {
	w := newVPNWorld(t)
	if err := w.LiftVPN(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := w.AddVPN(ctx, "/home/me/other.ovpn", openVPNProfile(t), nil); err != nil || !w.vpnHolds() {
		t.Fatalf("a new file must hold again: %v", err)
	}
	file := filepath.Join(w.dir, ".rogue", "vpn", profileAs)
	if err := errors.Join(os.Remove(file), os.MkdirAll(filepath.Join(file, "x"), 0o700)); err != nil { // so that saving fails
		t.Fatal(err)
	}
	if err := w.AddVPN(ctx, "/home/me/third.ovpn", openVPNProfile(t), nil); err == nil {
		t.Fatal("it was saved")
	}
	if !w.vpnHolds() || !w.onlyVPN() {
		t.Error("tools may now use the normal network")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w.open(t)
	v, err := w.VPN()
	if err == nil || v == nil || !v.Holds() || v.File != "other.ovpn" {
		t.Errorf("%+v, %v", v, err)
	}
	if err := w.RemoveVPN(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(keychainService, w.c.ID()+"/vpn/key/0"); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("the key is still in the keychain: %v", err)
	}
}

func TestVPNKeysStayInTheKeychain(t *testing.T) {
	w := newVPNWorld(t)
	id := w.c.ID()
	if _, err := keyring.Get(keychainService, id+"/vpn/key/2"); err != nil {
		t.Errorf("a long key is not in pieces: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(w.dir, ".rogue", "vpn", profileAs)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", fi, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(w.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		for _, secret := range []string{"hunter2-secret", someKey(2, 3000)[:50]} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s holds a secret", p)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	w.open(t)
	if v, err := w.VPN(); err != nil || v == nil || !v.Holds() || v.Login != "ana" {
		t.Fatalf("after opening again: %+v, %v", v, err)
	}
	if err := w.RemoveVPN(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"key/0", "key/2", "user/0", "password/0"} {
		if _, err := keyring.Get(keychainService, id+"/vpn/"+name); !errors.Is(err, keyring.ErrNotFound) {
			t.Errorf("%s is still in the keychain: %v", name, err)
		}
	}
	if v, err := w.VPN(); v != nil || err != nil || w.vpnHolds() {
		t.Errorf("%+v, %v", v, err)
	}
}

func TestWrongVPNPassword(t *testing.T) {
	w := newVPNWorld(t)
	w.h.vpn.answer = runner.VPNDown
	if err := w.ConnectVPN(ctx); !errors.Is(err, ErrVPNLogin) {
		t.Fatalf("%v", err)
	}
	until(t, "the password to be forgotten", func() bool { v, err := w.VPN(); return err == nil && v.Asks })
	if err := w.ConnectVPN(ctx); !errors.Is(err, ErrVPNLogin) || w.h.vpn.count() != 1 {
		t.Errorf("%v, asked %d times", err, w.h.vpn.count())
	}
}

func TestNamesInsideTheClient(t *testing.T) {
	w := newVPNWorld(t)
	inside := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	if err := w.VPNNames(ctx, inside); err != nil {
		t.Fatal(err)
	}
	w.dns.mu.Lock()
	w.dns.asked = nil
	w.dns.mu.Unlock()
	if _, err := w.Lookup(ctx, "db.inside.test"); err == nil {
		t.Error("looked up without the VPN")
	}
	w.h.vpn.answer = runner.VPNUp
	if err := w.ConnectVPN(ctx); err != nil {
		t.Fatal(err)
	}
	if got := w.h.vpn.orders[0].Names; !slices.Equal(got, inside) {
		t.Errorf("%v", got)
	}
	// The name leads to the excluded machine, which only the client's own name
	// server knows.
	p, err := w.Preview(ctx, command("curl http://db.inside.test/"))
	if err != nil || p.Answer == action.Run {
		t.Errorf("%+v, %v", p, err)
	}
	w.dns.mu.Lock()
	defer w.dns.mu.Unlock()
	if slices.ContainsFunc(w.dns.asked, func(n string) bool { return strings.Contains(n, "inside") }) {
		t.Errorf("a name of the client went to someone else: %v", w.dns.asked)
	}
	if !slices.Contains(w.h.vpn.asked, "db.inside.test") {
		t.Errorf("asked %v", w.h.vpn.asked)
	}
}

// A new runner gets the VPN of the one before, and nothing runs until it is up.
func TestVPNComesBackWithANewRunner(t *testing.T) {
	w := newVPNWorld(t)
	w.h.vpn.answer = runner.VPNUp
	if err := w.ConnectVPN(ctx); err != nil {
		t.Fatal(err)
	}
	w.h.vpn.mu.Lock()
	w.h.vpn.state, w.h.vpn.answer = runner.VPNState{State: runner.VPNOff}, ""
	w.h.vpn.mu.Unlock()
	w.h.stop()
	if !w.vpnHolds() {
		t.Fatal("the VPN counts as up without a runner")
	}
	p, err := w.Propose(ctx, command("nmap 10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	if w.h.started() != 0 {
		t.Fatal("it ran without the VPN")
	}
	go func() { _ = w.ConnectVPN(ctx) }()
	until(t, "a second order", func() bool { return w.h.vpn.count() >= 2 })
	w.h.vpn.is(runner.VPNState{State: runner.VPNUp})
	if a, err := w.Wait(ctx, p.ID); err != nil || a.State != casefile.StateDone {
		t.Errorf("%+v, %v", a, err)
	}
}

func TestNoVPNWithoutAGateway(t *testing.T) {
	w := newWorld(t, "10.0.0.0/24")
	if err := w.AddVPN(ctx, "lab.ovpn", openVPNProfile(t), nil); err == nil || !strings.Contains(err.Error(), "Linux") {
		t.Errorf("%v", err)
	}
	if v, err := w.VPN(); v != nil || err != nil {
		t.Errorf("%+v, %v", v, err)
	}
}
