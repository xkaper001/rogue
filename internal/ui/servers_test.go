package ui

import (
	"errors"
	"testing"
)

// toServers opens the page with the servers.
func (d *driver) toServers() {
	d.t.Helper()
	d.press("ctrl+k")
	d.write("MCP servers")
	d.press("enter")
	d.sees("Other security tools the agent can use")
}

// addBurp goes through the three steps.
func (d *driver) addBurp() {
	d.t.Helper()
	d.world.Server.IsBurp()
	d.toServers()
	d.press("n", "enter", "enter")
	d.sees("Burp Suite is connected", "It stays off until you turn it on for a workspace")
	d.press("enter")
	d.sees("on in 0 workspaces")
}

func TestAddingBurp(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		b := d.world.Server.IsBurp()
		d.world.Server.Err = errors.New("nothing answers at 127.0.0.1:9876")
		d.toServers()
		d.sees("No servers yet")
		d.picture("settings-servers-empty")
		d.press("n")
		d.sees("Which tool do you want to connect?", "Look at and send web requests")
		d.picture("server-choice")
		d.press("enter")
		d.sees("Get Burp Suite ready", "Enable tools that can edit your config", "Rogue looks for Burp at 127.0.0.1:9876")
		d.later()
		d.picture("server-prepare")
		d.press("e")
		d.sees("Where is Burp Suite?")
		d.press("ctrl+u")
		d.answer("10.0.0.9:9876")
		d.sees("must run on this computer")
		d.press("ctrl+u")
		d.answer("127.0.0.1:9900")
		d.sees("Rogue looks for Burp at 127.0.0.1:9900")

		d.press("esc", "esc") // closing loses nothing
		d.press("n")
		d.sees("Which tool do you want to connect?", "Saved")
		d.press("enter", "enter")
		d.sees("That did not work", "Nothing answers", "with “Enabled” on in its MCP tab")
		d.picture("server-failed")
		if b.Changes() > 0 {
			t.Error("the settings of Burp changed before anyone used it")
		}
		d.world.Server.Err = nil
		d.press("t")
		d.sees("Burp Suite is connected", "Read history", "looks at what’s already saved", "through Rogue’s firewall", "The agent never gets them")
		d.picture("server-check")

		d.press("l")
		d.sees("What does “Read history” do?")
		d.press("down", "enter") // up needs no second yes
		d.press("l", "up", "enter")
		d.sees("Count “Read history” as only passive?")
		d.press("y")
		d.press("down", "l", "up", "enter")
		d.sees("reaches a target, so it cannot be passive")
		d.press("enter")
		d.sees("on in 0 workspaces", "127.0.0.1:9900")
		list, err := d.world.App.Servers()
		if err != nil || len(list) != 1 || b.Changes() > 0 {
			t.Fatalf("%v, %v", list, err)
		}
		if x, _ := list[0].Tool("send_http1_request"); string(x.Risk()) != "active" {
			t.Errorf("%+v", x)
		}
		d.press("n") // the answers are gone
		d.sees("Which tool do you want to connect?")
		d.hides("Saved.")
	})
}

func TestBurpInAWorkspace(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.addBurp()
		b := d.world.Server.Burp
		before := b.Text("user_options")
		d.press("u")
		d.sees("Use Burp Suite in acme-external?", "your own browsing in it too")
		d.picture("server-use")
		d.press("n")
		d.sees("off here")
		if b.Changes() > 0 {
			t.Fatal("the settings of Burp changed without a yes")
		}
		d.press("u", "y")
		d.sees("● connected", "on in 1 workspace")
		if b.Changes() == 0 {
			t.Fatal("Burp does not use the proxy")
		}
		d.later()
		d.picture("settings-servers")
		d.press("enter")
		d.sees("what it says", "Always applies")
		d.press("down", "down", "down", "down", "down", "down", "down")
		d.press("space")
		d.sees("off until you allow it here")
		d.picture("settings-server-tools")
		d.press("esc", "esc")
		d.sees("1 on")
		d.press("end", "up")
		d.sees("through Rogue’s firewall", "● connected")
		d.picture("work-servers")
		d.press("enter")

		d.press("u") // off
		d.sees("Burp Suite still points at Rogue’s firewall", "it has no connection")
		d.picture("server-old-settings")
		d.press("esc")
		d.sees("Press r")
		if b.Text("user_options") == before {
			t.Error("the old settings came back without a yes")
		}
		d.press("x") // it cannot be forgotten like this
		d.sees("still points at Rogue’s firewall")
		d.press("down", "enter")
		d.sees("What it sends no longer goes through Rogue")
		if b.Text("user_options") != before {
			t.Error("the old settings are not back")
		}
		d.press("x", "y")
		d.sees("No servers yet")
	})
}

func TestRogueNoticesABurpThatWasLeft(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.addBurp()
		b := d.world.Server.Burp
		d.press("u", "y", "esc")
		changes := b.Changes()
		d.press("ctrl+c") // it asks before it leaves
		d.sees("Burp Suite still points at Rogue’s firewall")
		d.press("esc")
		if !d.quit || b.Changes() != changes {
			t.Fatalf("quit %v", d.quit)
		}
		close(d.done)
		d.launch("")
		d.sees("Burp Suite still points at Rogue’s firewall", "Rogue asks again the next time it opens")
		d.press("down", "down", "enter")
		if left, err := d.world.App.LeftBehind(); err != nil || len(left) > 0 || b.Changes() != changes {
			t.Errorf("%v, %v", left, err)
		}
	})
}

func TestWithoutTheFirewallBurpOnlyReads(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.addBurp()
		b := d.world.Server.Burp
		d.press("u")
		d.sees("The agent can only read here", "add a Linux machine in Tools hosts")
		d.press("y")
		d.sees("only reading", "Add a Linux tools host in Settings, Tools hosts")
		if b.Changes() > 0 {
			t.Error("its settings changed, and there is no proxy")
		}
		d.later()
		d.picture("settings-servers-reading")
	})
}

// addOther adds a server Rogue knows nothing about.
func (d *driver) addOther(tools ...string) {
	d.t.Helper()
	d.world.Server.Has(tools...)
	d.toServers()
	d.press("n", "down", "down", "enter")
	d.sees("What is its address or command?")
	d.answer("127.0.0.1:7000/mcp")
	d.sees("What should Rogue call it?")
	d.press("ctrl+u")
	d.answer("Helper")
	d.sees("Does it need a token?")
	d.press("enter")
	d.sees("Helper is connected", "outside Rogue’s firewall")
}

func TestAnotherServer(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.addOther("read", "send")
		d.sees("[ ] read", "[ ] send", "Nothing on the network holds this server to your scope")
		d.picture("server-check-other")
		d.press("down", "space", "enter")
		d.press("u")
		d.sees("Helper is outside Rogue’s firewall")
		d.press("y", "enter")
		d.sees("may reach a target", "Autonomous leaves those steps out")
		d.press("enter")
		d.sees("These are the words of Helper. Nobody checked them")
		d.picture("server-words")
		d.press("esc")
		d.world.Server.Change("send", "Now it does something else")
		d.press("t")
		d.later()
		d.sees("changed since you allowed it, so it is off")
		list, err := d.world.App.Servers()
		if x, _ := list[0].Tool("send"); err != nil || x.Allowed {
			t.Errorf("%+v, %v", x, err)
		}
	})
}
