package ui

import (
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

func (d *driver) addHost(name string) {
	d.t.Helper()
	d.press("s", "n")
	d.sees("Where do your tools run?")
	d.press("enter")
	d.sees("Who should Rogue sign in as?", "The user name on "+name)
	d.press("enter")
}

func TestAddingAToolsHost(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		d.world.SSH = []string{"kali-cloud", "kali-vm"}
		d.press("s")
		d.sees("this computer", "it needs Linux")
		d.picture("settings-hosts-empty")
		d.press("n")
		d.sees("kali-cloud", "Another machine")
		d.picture("host-choice")
		d.press("down", "down", "enter")
		d.answer("-oProxyCommand=evil") // ssh would take it for an option
		d.sees("not the address of a computer")
		d.press("esc")
		d.press("up", "up", "enter")
		d.sees("Who should Rogue sign in as?", "kali")
		d.press("enter")

		d.sees("Is this the machine you meant?", h.Key.Fingerprint, "You have not seen this key before")
		d.picture("host-key")
		if len(h.Confirmed) != 0 {
			t.Fatal("the key was accepted before anyone saw it")
		}
		h.Login.Password, h.Login.Prompt = secret(), "kali@203.0.113.24's password: "
		d.press("enter")
		d.sees("ssh needs your password", "the tools host kali-cloud", "┃ kali@203.0.113.24's password:", "does not keep it")
		if len(h.Confirmed) != 1 || d.sudo.Len() != 0 {
			t.Errorf("%v, %q", h.Confirmed, d.sudo.String())
		}
		d.picture("password-ssh")
		d.reply(secret())
		d.sees("Put Rogue’s runner on kali-cloud?", "/opt/rogue", "cannot tell if it is encrypted")
		d.picture("host-install")
		if h.Installed != 0 {
			t.Fatal("it was installed before anyone agreed")
		}
		h.Login.Password = ""
		d.press("enter")
		d.sees("kali-cloud is ready", "the client may need to agree")
		d.picture("host-ready")
		d.press("enter")
		d.sees("TOOLS HOSTS", "kali-cloud")
		d.press("down", "d")
		d.sees("checked just now, default")
		time.Sleep(noticeTime)
		d.settle()
		d.picture("settings-hosts")
		d.press("i")
		d.sees("Tools on kali-cloud", "nmap")
		d.press("esc")
		d.size(60, 20)
		d.press("enter")
		d.sees("HOST KEY, CONFIRMED BY YOU")
		d.press("esc")
		d.size(160, 45)
		d.press("tab")
		d.sees("after 30 minutes")
		d.press("down", "down", "enter", "down", "enter")
		if got := d.world.App.Away(); got != 120 {
			t.Errorf("away for %d minutes", got)
		}
		time.Sleep(noticeTime)
		d.settle()
		d.picture("settings-away")
		d.press("shift+tab", "down", "x")
		d.sees("Remove kali-cloud")
		d.press("y")
		d.hides("kali-cloud")
	})
}

func TestHostWithAnotherKey(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		d.world.SSH = []string{"kali-cloud"}
		h.Key.Changed = true
		d.addHost("kali-cloud")
		d.sees("The key of kali-cloud has changed", "pretending")
		d.picture("host-key-changed")
		d.press("enter") // the default is to stop
		d.sees("Settings")
		d.press("n", "enter", "c", "enter") // and here it is No
		d.sees("has changed")
		if len(h.Confirmed) != 0 {
			t.Fatal("the new key was accepted")
		}
		d.press("c", "y")
		if len(h.Confirmed) != 1 {
			t.Error("the operator could not accept it")
		}
		d.press("esc", "esc")
	})
}

func TestHostThatCannotBeUsed(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		d.world.SSH = []string{"old"}
		h.Err = apptest.ErrUnreachable
		d.addHost("old")
		d.sees("That did not work", "cannot be reached")
		d.picture("host-failed")
		h.Err, h.Report.Kernel = nil, "4.19.0"
		d.press("enter", "enter")
		d.sees("old cannot run your tools", "too old for the firewall")
		d.press("enter") // nothing to agree to
		d.sees("cannot run your tools")
		d.press("esc")
		if list, _ := d.world.App.Hosts(); len(list) != 0 || h.Installed != 0 {
			t.Errorf("%v, installed %d", list, h.Installed)
		}
		d.press("esc")
	})
}

// onHost makes a workspace whose tools run on a made-up host.
func (d *driver) onHost() *apptest.Host {
	d.t.Helper()
	h := d.world.Host()
	h.Ready()
	d.world.SSH = []string{"kali-cloud"}
	d.addHost("kali-cloud")
	d.press("enter", "enter") // the key, then the report
	d.press("down", "d", "esc")
	d.create()
	return h
}

func TestWorkingOnAToolsHost(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.onHost()
		d.sees("kali-cloud", "firewall on")
		d.world.Answer("-sV", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.world.Answer("-sn", `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host><runstats><finished time="2"/></runstats></nmaprun>`)
		release := d.world.Hold()
		defer release()
		d.choose("10.0.0.0/24")
		d.press("r")
		d.sees("Run the tools of this workspace on kali-cloud?", "pass through kali-cloud")
		d.press("y")
		d.press("enter") // the same scan without the excluded address
		d.sees("runs on", "kali-cloud, firewall on")
		d.press("enter")
		if d.sudo.Len() != 0 { // no password is needed, so the screens stay
			t.Errorf("%q", d.sudo.String())
		}
		if len(d.world.Started()) != 1 {
			t.Fatalf("nothing ran:\n%s", d.text())
		}

		h.Lose()
		time.Sleep(time.Second)
		d.settle()
		d.sees("kali-cloud, no connection", "stop --all")
		d.picture("host-lost")
		h.Return()
		time.Sleep(noticeTime + time.Second)
		d.settle()
		d.sees("● kali-cloud")

		d.press("ctrl+c")
		d.sees("1 action goes on without Rogue, on kali-cloud", "To stop everything from another computer")
		d.picture("quit-remote")
		d.press("ctrl+c") // it quits, and the tool goes on
		h.Finish()
		close(d.done)
		d.launch("acme-external")
		time.Sleep(3 * time.Second)
		d.settle()
		d.choose("Jobs")
		d.press("enter")
		d.sees("done", "kali-cloud", "E-001")
		if n := len(d.world.Started()); n != 1 {
			t.Errorf("it ran %d times", n)
		}
		d.press("esc")
	})
}

func TestChangingTheToolsHost(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.onHost()
		d.press("ctrl+k")
		d.answer("Tools hosts")
		d.sees("used here")
		d.press("u")
		d.sees("this computer", "opens the workspace again")
		d.press("y")
		d.sees("this computer", "acme-external")
	})
}
