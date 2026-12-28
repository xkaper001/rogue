package ui

import (
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

// modelLines are the models as lines of a list.
func modelLines(list []app.AIModel) []option {
	out := make([]option, 0, len(list))
	for _, x := range list {
		o := option{value: x.Name, label: x.Name, also: x.Title}
		if x.Price.Known {
			o.right = priceWords(x.Price.In, x.Price.Out, x.Price.UpTo)
			o.less = o.right
		}
		if x.Window > 0 {
			o.right += spaces(6-len(roughly(x.Window))) + "reads " + roughly(x.Window)
		}
		out = append(out, o)
	}
	return out
}

// roughly writes a number of tokens in a few letters, never as more than it is.
func roughly(n int) string {
	switch {
	case n >= 10_000_000:
		return itoa(n/1_000_000) + "M"
	case n >= 1_000_000:
		return strings.TrimSuffix(itoa(n/1_000_000)+"."+itoa(n/100_000%10), ".0") + "M"
	case n >= 1000:
		return itoa(n/1000) + "k"
	}
	return itoa(n)
}

func findModel(list []app.AIModel, name string) (app.AIModel, bool) {
	i := slices.IndexFunc(list, func(x app.AIModel) bool { return x.Name == name })
	if i < 0 {
		return app.AIModel{Name: name}, false
	}
	return list[i], true
}

// fits reports whether the agent can work with a model.
func fits(p app.AI, list []app.AIModel, name string) error {
	p.TakeNamed(name, list, time.Time{})
	p.Fill()
	return p.Check()
}

// modelFacts is everything the service says about the chosen model.
func modelFacts(l look, p app.AI, list []app.AIModel, name string, w int) []string {
	x, ok := findModel(list, name)
	if !ok {
		return wrap("Rogue then knows neither its price nor how much it reads. You can add both on the last page.", w, l.dim)
	}
	var out []string
	if x.Price.Known {
		out = append(out, wrap(priceWords(x.Price.In, x.Price.Out, x.Price.UpTo)+perMillion(x.Price), w, l.plain)...)
	} else if x.Price.Why != "" {
		out = append(out, wrap("Price not known: "+x.Price.Why, w, l.attention)...)
	} else {
		out = append(out, wrap("Price not known. You can add it on the last page.", w, l.dim)...)
	}
	size := "The service does not say how much it reads at once"
	if x.Window > 0 {
		size = "reads " + app.Commas(int64(x.Window)) + " tokens at once"
	}
	if x.Most > 0 {
		size += ", writes at most " + app.Commas(int64(x.Most))
	}
	out = append(out, wrap(size, w, l.plain)...)
	if x.Title != "" {
		out = append(out, l.dim.Render(cut(app.Escape(x.Title), w, "…")))
	}
	if kept := keeps(p, x); kept != "" {
		out = append(out, wrap(kept, w, l.attention)...)
	}
	return out
}

func perMillion(x app.AIPrice) string {
	if x.In == 0 && x.Out == 0 {
		return ", the service says"
	}
	return " for a million tokens"
}

// keeps says what the operator typed for this model that the service sees
// differently.
func keeps(p app.AI, x app.AIModel) string {
	if p.Model != x.Name {
		return ""
	}
	var out []string
	if x.Price.Known && p.Priced && p.PriceFrom != app.FromService && (p.In != x.Price.In || p.Out != x.Price.Out) {
		out = append(out, "Your own price stays: "+priceLine(p)+". The service says "+priceWords(x.Price.In, x.Price.Out, x.Price.UpTo)+".")
	}
	if after := p; x.Window > 0 && p.Window > 0 {
		if after.Take(x, time.Time{}); after.Window != x.Window {
			out = append(out, "It stays at the "+app.Commas(int64(p.Window))+" tokens you set. The service says that it reads "+app.Commas(int64(x.Window))+".")
		}
	}
	return strings.Join(out, " ")
}

// changed says what choosing the same model again changed, or did not change
// although the service sees it differently.
func changed(before, after app.AI, list []app.AIModel) string {
	x, ok := findModel(list, after.Model)
	if !ok || before.Model != after.Model {
		return ""
	}
	var out []string
	switch {
	case before.Priced && !after.Priced:
		out = append(out, "The service no longer gives a price for this model that Rogue can count with. It was "+priceLine(before)+".")
	case before.Priced && priceLine(before) != priceLine(after):
		out = append(out, "The service has a new price for this model: "+priceLine(after)+". Before, it was "+priceLine(before)+".")
	}
	if before.Window > 0 && before.Window != after.Window {
		out = append(out, "It reads "+app.Commas(int64(after.Window))+" tokens at once now, as the service says. Before, it was "+app.Commas(int64(before.Window))+".")
	}
	if kept := keeps(after, x); kept != "" {
		out = append(out, kept)
	}
	return strings.Join(out, " ")
}

// refresh takes the price that the service has now, for a model whose price came
// from there. It says so if it is another one.
func refresh(p *app.AI, list []app.AIModel, now time.Time) string {
	x, ok := findModel(list, p.Model)
	if !ok || p.PriceFrom != app.FromService {
		return ""
	}
	before := *p
	p.Take(x, now)
	return changed(before, *p, list)
}
