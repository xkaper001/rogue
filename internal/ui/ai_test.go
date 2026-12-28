package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/zalando/go-keyring"
)

const madeUpKey = "made-up-key-1234"

// addAI answers every question about a service.
func (d *driver) addAI() {
	d.t.Helper()
	d.press("s", "shift+tab", "n", "enter")
	d.answer("https://api.example.com/v1")
	d.answer(madeUpKey)
	d.press("enter")
	d.sees("Your AI is ready")
}

func TestAddingAnAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.press("s", "shift+tab")
		d.sees("No AI yet", "Rogue works without one")
		d.picture("settings-ai-empty")
		d.press("n")
		d.sees("Which AI should Rogue use?", "An AI on this computer")
		d.picture("ai-choice")
		d.press("enter")
		d.answer("http://api.example.com/v1")
		d.sees("Use https")
		d.press("ctrl+u")
		d.answer("https://api.example.com/v1")
		d.sees("What’s your key?", "only ever sent to api.example.com")
		d.write(madeUpKey)
		d.hides(madeUpKey)
		d.picture("ai-key")
		if d.world.AI.Tests != 0 {
			t.Fatal("the service was contacted too early")
		}
		d.press("enter")
		d.sees("Which model?", "200,000 tokens", "Type a name")
		d.picture("ai-model")
		d.press("enter")
		d.sees("Your AI is ready", "nothing about your work", "200,000 tokens", "saved in your system keychain", "not known", "1,000,000 tokens")
		d.picture("ai-ready")
		if d.world.AI.Tests != 1 || d.world.AI.Requests() != 0 {
			t.Errorf("%d tests, and sent %q", d.world.AI.Tests, d.world.AI.Sent())
		}
		d.press("p")
		d.answer("cheap")
		d.sees("Type an amount")
		d.press("ctrl+u")
		d.answer("3")
		d.answer("15")
		d.sees("Is this right?", "$3.00 in, $15.00 out", "$5.00", "$40.00")
		d.picture("ai-review")
		d.press("ctrl+s", "enter")
		d.sees("AI providers", "example-large", "in use", "used this month")
		time.Sleep(noticeTime)
		d.settle()
		d.picture("settings-ai")

		list, err := d.world.App.AIs()
		if err != nil || len(list) != 1 || !list[0].Priced || list[0].Tested.IsZero() || !list[0].Default {
			t.Fatalf("%+v %v", list, err)
		}
		if key, _ := keyring.Get("rogue", "ai/"+list[0].KeyID); key != madeUpKey {
			t.Errorf("the keychain holds %q", key)
		}
		d.keyInNoFile()
		d.press("x", "y")
		d.sees("No AI yet")
		if _, err := keyring.Get("rogue", "ai/"+list[0].KeyID); !errors.Is(err, keyring.ErrNotFound) {
			t.Error("the key stayed in the keychain:", err)
		}
	})
}

func TestReadyAddresses(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		typed := func() string { return d.m.screen.(*form).field.value() }
		is := func(want string) {
			t.Helper()
			if got := typed(); got != want {
				t.Errorf("the field has %q, not %q", got, want)
			}
		}
		d.press("s", "shift+tab", "n", "enter")
		d.sees("OpenRouter", "https://api.experientiallabs.ai/v1")
		is("") // which service it is, is for the operator to say
		d.picture("ai-address")
		d.press("down", "down", "up")
		is("https://openrouter.ai/api/v1")
		d.press("up", "up")
		is("https://openrouter.ai/api/v1")

		// A name is not an address. Enter only fills it in, to be seen first.
		d.clearField()
		d.write("groq")
		d.hides("OpenRouter")
		d.press("enter")
		d.sees("What’s the service’s address?")
		is("https://api.groq.com/openai/v1")
		d.picture("ai-address-found")
		d.press("enter")
		d.sees("What’s your key?", "only ever sent to api.groq.com")
		d.press("esc")
		is("https://api.groq.com/openai/v1")
		d.sees("OpenRouter") // all are there again

		// What is pasted replaces a ready one, and any other address still works.
		d.send(tea.PasteMsg{Content: "https://api.example.com/v1"})
		is("https://api.example.com/v1")
		d.press("down")
		is("https://api.example.com/v1")
		d.press("enter")
		d.sees("only ever sent to api.example.com")
		d.press("esc")
		d.clearField()
		d.write("exper")
		d.press("tab", "enter")
		d.sees("only ever sent to api.experientiallabs.ai")
		if d.world.AI.Tests != 0 || d.world.AI.Lists != 0 {
			t.Error("a service was contacted before the key was there")
		}
	})
}

func (d *driver) keyInNoFile() {
	d.t.Helper()
	for _, dir := range []string{os.Getenv("ROGUE_HOME"), os.Getenv("ROGUE_WORKSPACES")} {
		err := filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if strings.Contains(string(b), madeUpKey) {
				d.t.Errorf("the key is in %s", p)
			}
			return err
		})
		if err != nil {
			d.t.Error(err)
		}
	}
}

func TestLeavingAndFinishingAnAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.press("s", "shift+tab", "n", "down", "enter")
		d.sees("Rogue starts nothing")
		d.sees("http://localhost:11434/v1", "Ollama", "LM Studio")
		d.picture("ai-address-local")
		d.press("enter")
		d.sees("Then leave this empty")
		d.press("esc", "esc", "esc")
		d.sees("No AI yet")
		d.world.AI.NoList = true
		d.press("n", "enter", "enter")
		d.sees("What’s your key?")
		d.press("enter")
		d.sees("What is the model called?", "No list of models", "You can type the name")
		d.world.AI.NoTools = true
		d.answer("tiny")
		d.sees("That did not work", "did not use the tool")
		d.picture("ai-failed")
		d.world.AI.NoTools = false
		d.press("enter")
		d.sees("Your AI is ready", "Key", "none")
		d.press("enter")
		d.sees("tiny", "on this computer")
	})
}

// A new key for another address must never reach the old one, or the other way.
func TestChangingAnAI(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.addAI()
		d.press("enter")
		before, _ := d.world.App.AIs()
		d.press("enter")
		d.sees("Is this right?", "https://api.example.com/v1")
		d.press("down", "enter")
		d.answer("another-made-up-key")
		d.press("esc")
		d.sees("AI providers")
		after, _ := d.world.App.AIs()
		if len(after) != 1 || after[0] != before[0] {
			t.Errorf("a change that was not finished was saved: %+v", after)
		}
		if key, _ := keyring.Get("rogue", "ai/"+after[0].KeyID); key != madeUpKey {
			t.Errorf("the saved service now has the key %q", key)
		}
		d.press("enter", "enter")
		d.press("ctrl+u")
		d.answer("https://other.example.com/v1")
		d.sees("What’s your key?", "only ever sent to other.example.com")
		d.answer("third-made-up-key")
		d.press("enter", "enter")
		d.sees("other.example.com")
		if _, err := keyring.Get("rogue", "ai/"+after[0].KeyID); !errors.Is(err, keyring.ErrNotFound) {
			t.Error("the old key stayed in the keychain:", err)
		}
	})
}
