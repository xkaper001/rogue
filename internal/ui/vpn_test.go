package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// vpnFile writes a made-up profile. Its keys belong to nobody.
func vpnFile(t *testing.T) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "training-lab.ovpn")
	block := func(kind string) string {
		return "-----BEGIN " + kind + "-----\n" + strings.Repeat("QUJD", 16) + "\n-----END " + kind + "-----\n"
	}
	text := "client\ndev tun\nremote vpn.lab.test 1194 udp\nup /etc/openvpn/update\nscript-security 2\nauth-user-pass\n<ca>\n" + block("CERTIFICATE") + "</ca>\n"
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func (d *driver) later() { time.Sleep(noticeTime); d.settle() }

func TestAddingAVPN(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		h := d.onHost()
		d.world.Name("vpn.lab.test", "192.0.2.9")
		d.press("ctrl+k")
		d.answer("Add a VPN")
		d.sees("Where is the VPN file?")
		d.answer("/nowhere/x.ovpn")
		d.sees("There is no file at")
		d.press("esc", "ctrl+k")
		d.answer("Add a VPN")
		d.answer(file)
		d.sees("Use training-lab.ovpn for this workspace?", "up /etc/openvpn/update", "script-security 2")
		d.picture("vpn-file")
		d.press("enter")
		d.sees("What is your user name")
		d.answer("ana")
		d.sees("And the password?")
		d.write("s3cret-word")
		d.hides("s3cret-word")
		d.picture("vpn-password")
		d.press("esc", "esc", "esc") // it can be finished later
		d.press("ctrl+k")
		d.answer("Add a VPN")
		d.sees("You started to add a VPN")
		d.press("enter", "enter")
		d.sees("What is your user name", "ana")
		d.press("enter")
		d.answer("s3cret-word")
		d.sees("Add this VPN?", "Nothing connects yet")
		d.picture("vpn-review")
		d.press("ctrl+s")
		d.sees("The VPN is added", "not connected", "hold everything")
		d.later()
		if n := len(h.VPN.Orders); n != 0 {
			t.Fatalf("it connected %d times before anyone asked", n)
		}

		h.VPN.Answer = apptest.UpVPN(time.Now())
		d.press("c")
		d.sees("Run the tools of this workspace on kali-cloud?")
		d.press("y")
		d.later()
		d.sees("● connected", "10.10.14.37", "10.10.10.0/24", "VPN 10.10.14.37", "Being reachable")
		if n := len(h.VPN.Orders); n != 1 || h.VPN.Orders[0].Secrets["password"] != "s3cret-word" {
			t.Fatalf("%d orders", n)
		}
		time.Sleep(66*time.Minute + 3*time.Second)
		d.settle()
		d.picture("vpn")
		d.press("tab")
		d.sees("Initialization Sequence Completed")
		d.press("tab")

		// The name servers of the other side count only after a yes.
		d.press("down", "down", "enter")
		d.sees("Look names up at 10.10.10.2, through the VPN?")
		d.press("y")
		d.sees("10.10.10.2", "press r")
		d.press("r")
		d.later()
		if o := h.VPN.Orders; len(o) != 2 || len(o[1].Names) != 1 {
			t.Errorf("%d orders", len(o))
		}

		h.VPN.Drop()
		d.settle()
		time.Sleep(time.Second)
		d.settle()
		d.sees("dropped, trying again", "The VPN dropped")
		d.later()
		d.picture("vpn-dropped")

		// Working without it needs a yes of its own.
		d.press("up", "up", "enter")
		d.sees("Let tools run without the VPN?", "The case keeps a record")
		d.press("n")
		d.sees("hold everything")
		d.press("x", "y")
		time.Sleep(time.Second)
		d.settle()
		d.sees("The VPN is removed")
		d.hides("VPN dropped")
	})
}

func TestRunningWaitsForTheVPN(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		h := d.onHost()
		d.world.Name("vpn.lab.test", "192.0.2.9")
		d.press("ctrl+k")
		d.answer("Add a VPN")
		d.answer(file)
		d.press("enter")
		d.answer("ana")
		d.answer("wrong")
		d.press("ctrl+s", "esc")
		d.choose("10.0.0.0/24")
		d.press("r", "y")
		d.sees("The VPN of this workspace is not connected", "Go on without connecting")
		d.picture("vpn-first")
		h.VPN.Answer = apptest.WrongLogin
		d.press("enter")
		d.sees("What is your user name for the VPN?", "did not accept")
		h.VPN.Answer = apptest.UpVPN(time.Now())
		d.answer("ana")
		d.answer("right")
		d.later()
		d.sees("Run on 10.0.0.0/24")
		if o := h.VPN.Orders; len(o) != 2 || o[1].Secrets["password"] != "right" {
			t.Errorf("%d orders", len(o))
		}
		d.press("esc")
	})
}
