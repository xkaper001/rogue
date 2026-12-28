package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// toVPN answers everything before the question about the VPN.
func (d *driver) toVPN() {
	d.t.Helper()
	d.press("n")
	d.answer("acme-internal")
	d.press("enter", "enter", "enter") // no goal, my own lab, no limits
	d.answer("10.0.0.0/24")
	d.press("enter", "enter")
	d.sees("Does this work need a VPN?")
}

// drafts is everything that was written about workspaces not made yet.
func drafts(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(os.Getenv("ROGUE_HOME"), "drafts", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(text)
	}
	return all.String()
}

func TestAVPNInSetup(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		again := func(question string) {
			t.Helper()
			d.sees(question)
			d.exit()
			d.launch("")
			d.press("enter")
			d.sees(question)
		}
		h := d.world.Host()
		h.Ready()
		d.world.SSH = []string{"kali-cloud"}
		d.addHost("kali-cloud")
		d.press("enter", "enter", "down", "d", "esc") // the key, the report, for new workspaces
		signIns := h.SignIns()
		d.toVPN()
		d.press("down", "enter")
		again("Where is the VPN file?")
		d.answer("/nowhere/x.ovpn")
		d.sees("There is no file at", "/nowhere/x.ovpn")
		d.press("ctrl+u")
		d.answer(file)
		d.sees("Use training-lab.ovpn for this workspace?", "Left out:", "up /etc/openvpn/update", "script-security 2")
		d.picture("new-vpn-file")
		d.press("enter")
		again("What is your user name for the VPN?")
		d.answer("ana")
		d.write("s3cret-word")
		d.hides("s3cret-word")
		d.press("esc")
		d.sees("What is your user name for the VPN?", "ana")
		d.press("enter", "enter")
		d.sees("Ready to create", "training-lab.ovpn", "ana, password typed")
		d.picture("new-review-vpn")
		text := drafts(t)
		for _, no := range []string{"s3cret-word", "BEGIN", "vpn.lab.test", "/etc/openvpn"} {
			if !strings.Contains(text, "training-lab.ovpn") || strings.Contains(text, no) {
				t.Errorf("%q in the draft:\n%s", no, text)
			}
		}

		// The password is gone after closing, so it is asked for again.
		again("Ready to create")
		d.sees("password not typed yet")
		d.press("ctrl+s")
		d.sees("And the password?", "type it once more")
		d.answer("s3cret-word")
		d.sees("Ready to create", "ana, password typed")
		d.press("ctrl+s")
		d.sees("Its VPN is not connected yet", "not connected")
		d.later()
		if n, s := len(h.VPN.Orders), h.SignIns(); n != 0 || s != signIns || len(d.world.Started())+len(d.world.Lookups()) != 0 {
			t.Errorf("setup contacted something: %d, %d, %q, %q", n, s-signIns, d.world.Started(), d.world.Lookups())
		}
		if v := d.m.work.snap.VPN; v == nil || v.Login != "ana" || v.Asks || len(v.Removed) != 2 {
			t.Errorf("%+v", v)
		}
	})
}

// A VPN on this computer connects when its workspace opens, but not when it was
// only just made.
func TestSetupDoesNotConnectOnThisComputer(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.toVPN()
		d.press("down", "enter")
		d.answer(file)
		d.press("enter")
		d.answer("ana")
		d.answer("s3cret-word")
		d.press("ctrl+s")
		d.later()
		d.hides("Connecting", "trying")
		if st := d.m.work.ws.VPNNow(); st.Up || st.Trying || st.Reason != "" || !st.Holds {
			t.Errorf("%+v", st)
		}
	})
}

func TestChangingTheMindAboutAVPN(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		d.toVPN()
		d.press("down", "enter")
		d.sees("A VPN runs inside Rogue’s firewall: it needs Linux")
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.exit()
		d.launch("")
		d.press("enter", "down", "enter")
		d.answer(file)
		d.press("down", "enter") // another file
		d.sees("Where is the VPN file?", "training-lab.ovpn")
		d.press("esc")
		d.sees("Does this work need a VPN?")
		d.press("up", "enter")
		d.sees("Ready to create")
		d.hides("training-lab.ovpn", "sign-in")
		d.press("end", "enter", "down", "enter") // from the review and back
		d.sees("Where is the VPN file?", "training-lab.ovpn")
		d.press("enter", "enter")
		d.answer("ana")
		d.answer("pass")
		d.sees("Ready to create", "ana, password typed")

		// The file goes before the draft is finished.
		d.exit()
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		d.launch("")
		d.press("enter")
		d.sees("Ready to create")
		d.press("ctrl+s")
		d.sees("Where is the VPN file?", "There is no file at")
	})
}

// Without the keychain the workspace is made, and nobody is left to think that
// it has its VPN.
func TestSetupSaysWhenTheVPNIsNotKept(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.toVPN()
		d.press("down", "enter")
		d.answer(file)
		d.press("enter")
		d.answer("ana")
		d.answer("s3cret-word")
		apptest.LockKeychain()
		d.press("ctrl+s")
		d.sees("The VPN of this workspace was not saved", "the keychain is locked", "Add it again")
		d.press("esc")
		d.sees("acme-internal", "10.0.0.0/24")
	})
}
