package ui

import (
	"strings"
	"testing"
)

// Enter alone goes from the first question to the review. Tab never moves on,
// and loses nothing.
func TestOnlyEnterMovesOn(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		stays := func(question string) {
			t.Helper()
			d.press("tab")
			d.sees(question)
		}
		d.press("n")
		d.write("acme")
		stays("What should we call this?")
		d.sees("acme")
		d.press("enter")
		stays("What do you want to find out?")
		d.sees("enter skip")
		d.write("a thing")
		stays("What do you want to find out?")
		d.sees("a thing", "enter save and continue", "^U clear")
		d.press("ctrl+u", "enter", "enter", "enter") // skipped, my own lab, no limits
		stays("What may you test?")
		d.sees("enter continue")
		d.write("10.0.0.5")
		stays("What may you test?")
		d.sees("enter add")
		d.hides("exact address", "1 of 1")
		d.press("enter") // adds it
		d.sees("What may you test?", "enter continue")
		d.press("up")
		stays("What may you test?")
		d.press("esc", "enter")
		stays("Is anything off limits?")
		d.press("enter")
		stays("Does this work need a VPN?")
		d.press("enter")
		d.sees("Ready to create", "none")
	})
}

// A user name and its password share a page, and are still answered one after
// the other.
func TestTwoSmallQuestionsShareAPage(t *testing.T) {
	file := vpnFile(t)
	drive(t, func(t *testing.T, d *driver) {
		d.world.Guard("10.0.0.10", "tcp", 1, 1000)
		d.toVPN()
		d.press("down", "enter")
		d.answer(file)
		d.press("enter")
		both := []string{"What is your user name for the VPN?", "And the password?"}
		d.sees(both...)
		d.press("enter") // each problem is below its own field
		if s := d.text(); strings.Index(s, "Type the user name") > strings.Index(s, both[1]) || !strings.Contains(s, "Type the user name") {
			t.Error(s)
		}
		d.answer("ana")
		if !strings.Contains(drafts(t), `"ana"`) {
			t.Error("the user name is not saved yet")
		}
		d.sees(append(both, "ana")...)
		d.press("enter")
		d.sees("Type the password")
		d.write("s3cret")
		d.press("esc")
		d.sees(append(both, "ana", "••••••")...)
		d.hides("s3cret")
		d.press("enter", "enter")
		d.sees("ana, password typed")
	})
}
