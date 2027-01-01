package ui

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app"
)

// fresh starts again as somebody who never used Rogue.
func (d *driver) fresh() {
	d.t.Helper()
	d.exit()
	if err := d.world.App.SetSetup(""); err != nil {
		d.t.Fatal(err)
	}
	d.launch("")
}

func TestFirstLaunch(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.SSH = []string{"kali-cloud"}
		d.fresh()
		d.sees("a workspace for AUTHORISED security testing.", "press enter to begin setup")
		d.picture("splash")
		d.press("enter")
		d.sees("How do you want to start?", "Only test systems you own or have written permission to test.")
		d.picture("first-mode")
		d.press("down", "down", "down", "enter")
		d.sees("Nothing works alone without Rogue’s firewall")
		d.press("up", "up", "up", "enter")
		d.sees("Where do your tools run?", "This computer", "kali-cloud", "Another machine")
		d.picture("first-host")
		// Closing in the middle loses nothing.
		d.exit()
		d.launch("")
		d.sees("Where do your tools run?")
		d.press("enter")
		d.sees("Which AI should Rogue use?", "None for now")
		d.picture("first-ai")
		d.press("enter")
		d.sees("What’s the service’s address?")
		d.answer("https://api.example.com/v1")
		d.answer(madeUpKey)
		d.press("enter")
		d.sees("Your AI is ready")
		d.press("enter")
		d.sees("What do you want to work on first?")
		d.picture("first-workspace")
		d.press("enter")
		d.sees("What should we call this?")
		d.answer("home-lab")
		d.press("enter", "enter", "enter")
		d.answer("10.0.0.5")
		d.press("enter", "enter", "enter", "ctrl+s") // nothing more, nothing off limits, no VPN
		d.mode("PLAN")
		d.sees("It waits for you.")
		d.exit()
		d.launch("")
		d.sees("RECENT", "home-lab")
	})
}

func TestSkippingTheFirstLaunch(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.fresh()
		d.press("esc")
		d.sees("No workspaces yet")
		d.exit()
		d.launch("")
		d.sees("No workspaces yet")
		d.fresh()
		d.press("enter", "enter", "enter", "down", "down", "enter", "down", "down", "enter")
		d.sees("No workspaces yet")
		if got := d.world.App.StartMode(); got != app.Plan {
			t.Error(got)
		}
	})
}

func TestTheFirstToolsHost(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		h := d.world.Host()
		d.world.SSH = []string{"kali-cloud"}
		d.fresh()
		d.press("enter", "enter", "down", "enter")
		d.sees("Who should Rogue sign in as?", "kali-cloud")
		d.press("esc", "esc")
		d.sees("Where do your tools run?", "This computer")
		d.press("enter", "enter")
		d.sees("Is this the machine you meant?")
		d.press("esc") // nothing was saved, so the question is still there
		d.sees("Where do your tools run?", "This computer")
		d.press("enter", "enter", "enter", "enter", "enter")
		d.sees("Which AI should Rogue use?")
		if list, err := d.world.App.Hosts(); err != nil || len(list) != 1 || !list[0].Default || h.Installed != 1 {
			t.Errorf("%+v %v", list, err)
		}
	})
}

// Closing at any question of the first launch comes back to that question, also
// inside the parts about the tools host and the AI.
func TestTheFirstLaunchGoesOnWhereItWasLeft(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Host()
		d.world.SSH = []string{"kali-cloud"}
		again := func(question string) {
			t.Helper()
			d.sees(question)
			d.exit()
			d.launch("")
			d.sees(question)
		}
		d.fresh()
		d.press("enter")
		again("How do you want to start?")
		d.press("enter")
		again("Where do your tools run?")
		d.press("down", "down", "enter")
		again("What is its address?")
		d.press("esc", "esc") // the list of machines, then the first launch
		again("This computer")
		d.press("down", "enter")
		again("Who should Rogue sign in as?")
		d.press("enter")
		d.sees("Is this the machine you meant?")
		d.press("esc")
		again("This computer")
		d.press("enter")
		again("Which AI should Rogue use?")
		d.press("down", "enter")
		again("What’s the service’s address?")
		d.press("esc", "esc")
		again("None for now")
		d.press("enter")
		again("What’s the service’s address?")
		d.answer("https://api.example.com/v1")
		again("What’s your key?")
		d.answer(madeUpKey)
		d.press("enter")
		d.sees("Your AI is ready")
		d.press("enter")
		again("What do you want to work on first?")
		d.press("enter")
		d.sees("What should we call this?")
		d.exit()
		d.launch("")
		d.sees("Finish setting up")
		d.press("enter")
		d.sees("What should we call this?")
	})
}
