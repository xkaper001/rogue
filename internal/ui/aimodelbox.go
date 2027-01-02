package ui

import (
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const notListed = "Rogue then knows neither its price nor how much it reads. You can add both on the last page."

// modelFacts is everything the service says about the chosen model, for the box
// beside the list.
func modelFacts(l look, p app.AI, list []app.AIModel, name string, w int) []string {
	x, ok := findModel(list, name)
	if !ok {
		return append(append(wrap("A model that isn’t listed", w, l.bold), ""), wrap(notListed, w, l.dim)...)
	}
	out := wrap(x.Name, w, l.bold)
	if x.Title != "" {
		out = append(wrap(x.Title, w, l.bold), wrap(x.Name, w, l.dim)...)
	}
	if x.Uncensored {
		out = append(out, l.danger.Bold(true).Render(uncensored))
	}
	out = append(out, "")
	fact := func(label, value string, st lipgloss.Style) { out = append(out, l.facts(w, label, value, st)...) }
	switch {
	case !x.Price.Known:
		out = append(out, priceMissing(l, x, w)...)
	case x.Price.In == 0 && x.Price.Out == 0:
		fact("Price", "free, the service says", l.good)
	default:
		fact("↓ in", price(x.Price.In), l.bold)
		fact("↑ out", price(x.Price.Out), l.bold)
		unit := "for a million tokens"
		if x.Price.UpTo {
			unit += ". These are the highest, such as for long requests"
		}
		out = append(out, wrap(unit, w, l.dim)...)
	}
	out = append(out, "")
	if x.Window > 0 {
		fact("Reads", app.Commas(int64(x.Window))+" tokens", l.plain)
	} else {
		fact("Reads", "not known", l.dim)
	}
	if x.Most > 0 {
		fact("Writes", app.Commas(int64(x.Most))+" tokens", l.plain)
	}
	for _, a := range abilities(l, x) {
		fact(a.label, a.value, a.style)
	}
	if kept := keeps(p, x); kept != "" {
		out = append(append(out, ""), wrap(kept, w, l.attention)...)
	}
	return out
}

// modelBrief is the most important about the chosen model, for below the list in
// a small window.
func modelBrief(l look, p app.AI, list []app.AIModel, name string, w int) []string {
	x, ok := findModel(list, name)
	if !ok {
		return wrap(notListed, w, l.dim)
	}
	out := priceMissing(l, x, w)
	if x.Price.Known {
		out = wrap(priceWords(x.Price.In, x.Price.Out, x.Price.UpTo)+perMillion(x.Price), w, l.plain)
	}
	size := "The service does not say how much it reads at once"
	if x.Window > 0 {
		size = "reads " + app.Commas(int64(x.Window)) + " tokens at once"
	}
	if x.Most > 0 {
		size += ", writes at most " + app.Commas(int64(x.Most))
	}
	out = append(out, wrap(size, w, l.plain)...)
	for _, a := range abilities(l, x) {
		if a.brief != "" {
			out = append(out, wrap(a.brief, w, a.style)...)
		}
	}
	if kept := keeps(p, x); kept != "" {
		out = append(out, wrap(kept, w, l.attention)...)
	}
	return out
}

func priceMissing(l look, x app.AIModel, w int) []string {
	if x.Price.Why != "" {
		return wrap("Price not known: "+x.Price.Why, w, l.attention)
	}
	return wrap("Price not known. You can add it on the last page.", w, l.dim)
}

func perMillion(x app.AIPrice) string {
	if x.In == 0 && x.Out == 0 {
		return ", the service says"
	}
	return " for a million tokens"
}

// ability is one thing that a service says about a model. brief is for what the
// operator must see also where there is little room.
type ability struct {
	label, value string
	style        lipgloss.Style
	brief        string
}

// abilities lists what the service says. What it is silent about is left out,
// because that is not a no.
func abilities(l look, x app.AIModel) (out []ability) {
	add := func(says app.Says, yes, no ability) {
		switch says {
		case app.Yes:
			out = append(out, yes)
		case app.No:
			out = append(out, no)
		}
	}
	if x.Chats == app.No {
		out = append(out, ability{"Chat", "no, so it cannot be the agent", l.danger, "The service says that it does not chat, so it cannot be the agent."})
	}
	add(x.Tools, ability{"Tools", "yes", l.plain, ""}, ability{"Tools", "no, and the agent needs them", l.attention, "The service says that it cannot use tools, which the agent needs."})
	add(x.Thinks, ability{"Thinking", "yes", l.plain, ""}, ability{"Thinking", "no", l.dim, ""})
	add(x.Pictures, ability{"Pictures", "it can read them", l.plain, ""}, ability{"Pictures", "no", l.dim, ""})
	kept := "may be kept"
	if x.OnRequest {
		kept = "may be kept, unless you ask the service not to"
	}
	add(x.Forgets, ability{"Your data", "not kept", l.good, ""}, ability{"Your data", kept, l.attention, ""})
	add(x.NoTraining, ability{"Training", "not with your data", l.good, ""}, ability{"Training", "may use your data", l.attention, ""})
	return out
}
