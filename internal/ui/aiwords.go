package ui

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

func limitLines(p app.AI, line func(id, label, value string) option) []option {
	if !p.Priced {
		return []option{line("tokens", "Job limit", app.Commas(p.JobTokens)+" tokens")}
	}
	return []option{line("job", "Job limit", "$"+money(p.JobLimit)), line("month", "Month limit", "$"+money(p.MonthLimit))}
}

func thinkingText(s string) string {
	if s == "" {
		return "as the service decides"
	}
	return s
}

// priceText is a price as it is typed, with every decimal, so that looking at it
// changes nothing.
func priceText(known bool, v float64) string {
	if !known {
		return ""
	}
	return decimals(strconv.FormatFloat(v, 'f', -1, 64))
}

// price writes dollars for a million tokens. One that is not zero never looks
// like zero.
func price(v float64) string {
	s := strconv.FormatFloat(v, 'f', 6, 64)
	if strings.Trim(s, "0.") == "" && v > 0 {
		return "less than $0.000001"
	}
	return "$" + decimals(strings.TrimRight(s, "0"))
}

// decimals adds zeros up to two decimals.
func decimals(s string) string {
	whole, rest, _ := strings.Cut(s, ".")
	return whole + "." + rest + strings.Repeat("0", max(0, 2-len(rest)))
}

func priceLine(p app.AI) string {
	if !p.Priced {
		return "not known"
	}
	return priceWords(p.In, p.Out, p.UpTo)
}

func priceWords(in, out float64, upTo bool) string {
	if in == 0 && out == 0 {
		return "free"
	}
	most := ""
	if upTo {
		most = "up to "
	}
	return most + price(in) + " in, " + price(out) + " out"
}

// priceSource says where the price comes from. One from before Rogue kept that
// was typed.
func priceSource(p app.AI) string {
	switch {
	case !p.Priced:
		return ""
	case p.PriceFrom == app.FromService:
		return ", from the service"
	}
	return ", typed"
}

// aiMoney is the price and the limits. when says how old the price is, and for a
// typed one also that it was typed.
func aiMoney(l look, w int, p app.AI, when string) []string {
	st := l.plain
	if !p.Priced {
		st = l.attention
	}
	source := priceSource(p)
	if when != "" && p.PriceFrom != app.FromService {
		source = ""
	}
	out := l.facts(w, "Price", priceLine(p)+source, st)
	if when != "" {
		out = append(out, l.fact(w, "", span{when, l.dim}))
	}
	for _, o := range limitLines(p, func(id, label, value string) option { return option{value: id, label: label, right: value} }) {
		out = append(out, l.fact(w, o.label, span{o.right, l.plain}))
	}
	return out
}

// readsAndWrites is how long a request and an answer may be.
func readsAndWrites(l look, w int, p app.AI) []string {
	out := []string{l.fact(w, "Reads at once", span{app.Commas(int64(p.Window)) + " tokens", l.plain})}
	if p.Most > 0 {
		out = append(out, l.fact(w, "Writes", span{"at most " + app.Commas(int64(p.Most)) + " tokens", l.plain}))
	}
	return out
}

// limitsText never says for how long the limits count, because the service does
// not say it beside them.
func limitsText(x app.AILimits) string {
	switch {
	case x.Tokens == 0:
		return app.Commas(x.Requests) + " requests at a time"
	case x.Requests == 0:
		return app.Commas(x.Tokens) + " tokens at a time"
	}
	return app.Commas(x.Requests) + " requests, " + app.Commas(x.Tokens) + " tokens at a time"
}

const aboutLimits = "Some services also say how many requests and tokens your key may use at a time, but not for how long that counts. Their help pages say it. It is not the same everywhere."

// facts is a fact that may need more than one line.
func (l look) facts(w int, label, value string, st lipgloss.Style) (out []string) {
	const at = 14 // as in fact
	for _, line := range wrap(value, w-at, st) {
		out = append(out, l.dim.Render(label+spaces(at-cellWidth(label)))+line)
		label = ""
	}
	return out
}

// money writes an amount with two decimals, or more if it is very small.
func money(v float64) string {
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 4, 64), "00")
}
