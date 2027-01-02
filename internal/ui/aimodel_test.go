package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

func dollars(in, out float64) app.AIPrice { return app.AIPrice{Known: true, In: in, Out: out} }

// manyModels is a list as long as those of the services that pass on others.
func manyModels() []app.AIModel {
	list := []app.AIModel{
		{Name: "acme/jolly-large", Title: "Acme: Jolly Large", Window: 200_000, Most: 64_000, Price: dollars(3, 15), Abilities: app.AIAbilities{Chats: app.Yes, Tools: app.Yes, Thinks: app.Yes, Pictures: app.Yes, Forgets: app.Yes, NoTraining: app.Yes}},
		{Name: "acme/jolly-large-long", Title: "Acme: Jolly Large, long", Window: 1_048_576, Most: 65_536, Price: app.AIPrice{Known: true, In: 2.5, Out: 15, UpTo: true}},
		{Name: "acme/jolly-small", Window: 131_072, Price: dollars(0.1, 0.4)},
		{Name: "acme/jolly-tiny:free", Window: 4096, Price: dollars(0, 0)},
		{Name: "acme/plain-talk", Title: "Acme: Plain Talk", Window: 163_840, Most: 32_768, Price: dollars(0.225, 0.9), Abilities: app.AIAbilities{Uncensored: true, Chats: app.Yes, Tools: app.No, Thinks: app.Yes, Pictures: app.No, Forgets: app.No, OnRequest: true, NoTraining: app.No}},
		{Name: "acme/voice", Window: 8192, Price: app.AIPrice{Why: "the service charges for something else than tokens"}, Abilities: app.AIAbilities{Chats: app.No}},
		{Name: "acme/router", Title: "Picks one for you", Window: 2_000_000, Price: app.AIPrice{Why: "it depends on the model that the service picks for each request"}},
	}
	for i := range 424 {
		list = append(list, app.AIModel{Name: fmt.Sprintf("maker-%02d/model-%03d-instruct", i%30, i), Window: 32_768, Price: dollars(0.05, 0.25)})
	}
	return list
}

func (d *driver) toModels() {
	d.t.Helper()
	d.press("s", "shift+tab", "n", "enter")
	d.answer("https://api.example.com/v1")
	d.answer(madeUpKey)
	d.sees("Which model?")
}

func (d *driver) clearField() { d.press("ctrl+u") }

func TestSearchingForAModel(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.AI.Models = manyModels()
		d.toModels()
		d.sees("431 to choose from", "acme/jolly-large", "Type a name", "search for a model", "↓$3     ↑$15", "↓ in          $3.00", "reads         200,000 tokens", "not with your data")
		d.hides("reads 200k", "part of its name")
		d.picture("ai-models")
		d.write("j") // letters that move or explain elsewhere go into the field
		d.sees("4 of 431")
		d.write("k?")
		d.sees("0 of 431", "Nothing matches", "jk?")
		d.press("esc")
		d.sees("Which model?", "431 to choose from")
		d.write("LARGE jolly")
		d.sees("2 of 431", "esc clear")
		d.press("down")
		d.sees("These are the highest")
		d.picture("ai-models-search")
		d.press("up", "up", "up", "pgdown", "pgdown", "pgup")
		d.sees("2 of 431")
		d.clearField()
		d.press("pgdown", "pgdown", "pgup", "down")
		d.sees("431 to choose from")
		d.press("esc")
		d.sees("What’s your key?")
		if d.world.AI.Tests != 0 || d.world.AI.Lists != 1 {
			t.Errorf("%d tests, %d lists", d.world.AI.Tests, d.world.AI.Lists)
		}
	})
}

// What the service says about a model, in the box and where there is no room for
// it. Uncensored is red in both.
func TestWhatAModelCanDo(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.AI.Models = manyModels()
		d.toModels()
		d.write("uncensored")
		d.sees("1 of 431", "acme/plain-talk  uncensored", "no, and the agent needs them", "may be kept, unless you ask", "may use your data")
		d.hides("chat ")
		l := d.m.look
		inList := l.danger.Render(" uncensored") // the stamp on the name took the other space
		if got := d.m.draw(); !strings.Contains(got, inList) || !strings.Contains(got, l.danger.Bold(true).Render("uncensored")) {
			t.Error("it is not red")
		}
		d.picture("ai-models-uncensored")
		d.clearField()
		d.write("voice")
		d.sees("no, so it cannot be the agent", "Price not known: the service charges")
		d.hides("tools ", "thinking") // the service says nothing about them
		d.size(60, 20)
		d.sees("The service says that it does not chat")
	})
}

func TestAModelThatIsNotInTheList(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.AI.Models = manyModels()
		d.toModels()
		d.write("acme/jolly-new")
		d.sees("0 of 431", "Nothing matches", "Try fewer letters", "Rogue then knows neither")
		d.picture("ai-models-none")
		d.press("enter")
		d.sees("What is the model called?", "acme/jolly-new")
		if d.world.AI.Tests != 0 {
			t.Fatal("a name that is not in the list was used without a yes")
		}
		d.press("esc")
		d.sees("Which model?")
		d.write("jolly")
		d.press("down", "down", "down", "down", "down", "down") // the last line is also there below matches
		d.press("enter")
		d.sees("What is the model called?", "jolly")
		d.clearField()
		d.answer("acme/jolly-new")
		d.sees("Your AI is ready", "acme/jolly-new", "not known", "128,000 tokens", "p add the price")
		// The one that was typed is still chosen when the page opens again.
		d.press("c", "down", "down", "enter")
		d.sees("Which model?", "› Type a name")
		d.press("enter")
		d.sees("acme/jolly-new")
	})
}

func TestTheServiceGivesThePrice(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.AI.Models = manyModels()
		d.world.AI.Limits = app.AILimits{Requests: 14_400, Tokens: 18_000}
		d.toModels()
		d.write("tiny")
		d.press("enter")
		d.sees("Which model?", "A model that reads fewer than 8000 tokens at once is too small for the agent")
		d.clearField()
		d.write("jolly large")
		d.press("enter")
		d.sees("Your AI is ready", "$3.00 in, $15.00 out, from the service", "200,000 tokens", "at most 64,000 tokens", "$5.00", "$40.00", "p change the price", "14,400 requests, 18,000 tokens at a time, read just now")
		d.hides("per minute", "per day", "without the price")
		d.picture("ai-ready-limits")
		d.press("?")
		d.sees("not for how long that counts", "Their help pages say it")
		d.press("esc", "c")
		d.sees("Is this right?", "$3.00 in, $15.00 out, from the service")

		// Looking at the price is not typing one.
		d.press("down", "down", "down", "down", "down", "enter", "enter", "enter")
		d.sees("Is this right?", "$3.00 in, $15.00 out, from the service")
		d.press("ctrl+s", "enter")
		d.sees("AI PROVIDERS", "in use")
		time.Sleep(2 * time.Hour)
		d.settle()
		d.sees("from the service", "read 2 hours ago", "14,400 requests, 18,000 tokens at a time, read 2 hours ago")
		d.picture("settings-ai-service")
		d.size(60, 20)
		d.press("enter")
		d.picture("settings-ai-service-open")
		list, err := d.world.App.AIs()
		if err != nil || len(list) != 1 || list[0].PriceFrom != app.FromService || list[0].Most != 64_000 || list[0].Limits.Requests != 14_400 || list[0].Limits.At.IsZero() {
			t.Errorf("%+v %v", list, err)
		}
	})
}

// toList opens the list from the review of a saved service.
func (d *driver) toList() {
	d.t.Helper()
	d.press("enter", "down", "down", "enter")
	d.sees("Which model?")
}

func TestChoosingTheSameModelAgain(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		models := []app.AIModel{{Name: "large", Window: 200_000, Price: dollars(3, 15)}, {Name: "small", Window: 32_000, Price: dollars(1, 2)}}
		d.world.AI.Models = models
		d.toModels()
		d.press("enter", "enter")
		d.sees("AI PROVIDERS", "in use")

		// The service has another price now.
		d.world.AI.Models = []app.AIModel{{Name: "large", Window: 200_000, Price: dollars(4, 20)}, models[1]}
		d.toList()
		d.sees("› large", "The service has a new price for this model: $4.00 in, $20.00 out. Before, it was $3.00 in, $15.00 out.")
		d.press("enter")
		d.sees("Is this right?", "$4.00 in, $20.00 out, from the service", "The service has a new price")
		d.picture("ai-new-price")

		// A typed price and a typed window stay, and Rogue says that they do.
		d.press("down", "down", "down", "enter")
		d.clearField()
		d.answer("64000")
		d.press("down", "down", "down", "down", "down", "enter")
		d.clearField()
		d.answer("1")
		d.clearField()
		d.answer("2")
		d.sees("Is this right?", "$1.00 in, $2.00 out, typed", "64,000 tokens")
		d.hides("new price")
		d.press("ctrl+s", "enter")
		d.sees("AI PROVIDERS", "typed just now")
		d.toList()
		// The box has no edge, so its lines are looked for one by one.
		d.sees("Your own price stays: $1.00 in, $2.00 out. The", "service says $4.00 in, $20.00 out. It stays at", "the 64,000 tokens you set.")
		d.press("enter")
		d.sees("Is this right?", "$1.00 in, $2.00 out, typed", "64,000 tokens", "Your own price stays")

		// The service gives no price any more. A typed one does not care.
		d.world.AI.Models = []app.AIModel{{Name: "large", Window: 200_000}, models[1]}
		d.press("down", "down", "enter", "enter")
		d.sees("$1.00 in, $2.00 out, typed")

		// Another model has its own price, and that can go away again.
		d.press("down", "down", "enter")
		d.write("small")
		d.press("enter")
		d.sees("$1.00 in, $2.00 out, from the service", "32,000 tokens")
		d.world.AI.Models = []app.AIModel{{Name: "large"}, {Name: "small", Window: 32_000, Price: app.AIPrice{Why: "x"}}}
		d.press("down", "down", "enter")
		d.sees("The service no longer gives a price for this model that Rogue can count with. It was $1.00 in, $2.00 out.")
		d.press("esc")
		d.sees("Is this right?", "not known", "Job limit 1,000,000 tokens")
	})
}

// Names and reasons come from outside.
func TestHostileModels(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		bad := "evil\x1b[2J\x1b]0;x\a\u202e\nname"
		d.world.AI.Models = []app.AIModel{{Name: bad, Title: bad}, {Name: strings.Repeat("long-", 60), Title: strings.Repeat("wide ", 24), Price: dollars(0.0000004, 9999.123456)}}
		d.toModels()
		for _, s := range sizes {
			d.size(s.w, s.h)
			for range 3 {
				got := d.text()
				if strings.ContainsAny(got, "\x1b\a\u202e") {
					t.Errorf("%q", got)
				}
				for i, line := range strings.Split(d.m.draw(), "\n") {
					if cellWidth(line) != s.w {
						t.Errorf("%s: line %d is %d cells wide", s.name, i+1, cellWidth(line))
					}
				}
				d.press("down")
			}
			d.press("up", "up", "up")
		}
		d.size(160, 45)
		d.press("down")
		d.sees("less than $0.000001", "$9999.123456")
	})
}

func TestPriceWords(t *testing.T) {
	for v, want := range map[float64]string{0.1: "$0.10", 3: "$3.00", 0.07: "$0.07", 0.075: "$0.075", 0.00004: "$0.00004", 0.0000001: "less than $0.000001", 10000: "$10000.00", 0.123456789: "$0.123457", 0: "$0.00"} {
		if got := price(v); got != want {
			t.Errorf("%v: %s", v, got)
		}
	}
	for v, want := range map[float64]string{0.0000001: "0.0000001", 0.1: "0.10", 3: "3.00", 0.123456789: "0.123456789"} {
		got := priceText(true, v)
		if back, err := app.Dollars(got); got != want || err != nil || back != v {
			t.Errorf("%v: %s, which is %v", v, got, back)
		}
	}
	for v, want := range map[float64]string{0.1: "$0.10", 3: "$3", 10: "$10", 100: "$100", 2.5: "$2.50", 0.844: "$0.844", 0.205725: "$0.206", 0.9999: "$1", 0.004: "$0.004", 0.0000001: "<$0.000001"} {
		if got := rounded(v); got != want {
			t.Errorf("%v: %s", v, got)
		}
	}
}
