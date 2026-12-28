package ui

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// With the gateway on, the screens may promise more, and show what it stopped.
func TestGatewayOn(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.world.Answer("-sV", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
		d.create()
		d.sees("firewall on")
		d.hides("not enforced")

		d.choose("10.0.0.10")
		d.sees("This is always blocked, for you and for the agent.")
		d.choose("10.0.0.0/24")
		d.press("r")
		d.hides("without the gateway?")
		d.sees("this computer, firewall on")
		d.press("esc")
		d.world.Answer("-sn", `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/></host><runstats><finished time="2"/></runstats></nmaprun>`)
		d.press("r", "enter", "enter")
		if len(d.world.Started()) != 1 {
			t.Fatalf("nothing ran:\n%s", d.text())
		}
		d.choose("Jobs")
		d.press("enter")
		d.sees("10.0.0.10 ports 1-1000/tcp", "was not tested")
		d.picture("job-blocked")
		d.press("esc")

		d.choose("Scope")
		d.press("enter", "n")
		d.answer("!https://app.acme.test/billing")
		d.sees("Rogue refuses any command it sees would") // the gateway cannot see pages
		d.press("esc")
	})
}

func TestNeverTouchWithTheGateway(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.press("n")
		d.answer("acme-external")
		d.answer("Check the public systems")
		d.press("enter", "enter")
		d.answer("10.0.0.0/24")
		d.press("enter")
		d.sees("Is anything off limits?", "These are always blocked, for you and for the agent.")
	})
}
