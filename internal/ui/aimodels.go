package ui

import (
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

const uncensored = "uncensored"

// modelLines are the models as lines of a list: only the name and the price.
func modelLines(list []app.AIModel) []option {
	out := make([]option, 0, len(list))
	for _, x := range list {
		o := option{value: x.Name, label: x.Name, also: x.Title}
		if x.Uncensored {
			o.warn = uncensored
			o.also += " " + uncensored
		}
		if x.Price.Known {
			o.right, o.less = priceShort(x.Price.In, x.Price.Out)
		}
		out = append(out, o)
	}
	return out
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
