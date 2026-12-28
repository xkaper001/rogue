package providers

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// Take makes m the model, with what the service says about it. What the
// operator typed for the same model stays.
func (p *Provider) Take(m Model, now time.Time) {
	same := m.Name == p.Model
	if !same {
		// Every model has its own price and limits.
		p.Model, p.Limits = m.Name, Limits{}
		p.forgetPrice()
		if p.WindowFrom == FromService {
			p.Window, p.WindowFrom = 0, ""
		}
	}
	p.Most = m.Most
	usual := p.WindowFrom == "" && (p.Window == 0 || p.Window == DefaultWindow) // nobody chose it
	if m.Window > 0 && (!same || usual || p.WindowFrom == FromService) {
		p.Window, p.WindowFrom = m.Window, FromService
	}
	switch {
	case p.Priced && p.PriceFrom != FromService:
	case m.Price.Known:
		p.Priced, p.In, p.Out, p.UpTo, p.PriceFrom, p.PriceAt = true, m.Price.In, m.Price.Out, m.Price.UpTo, FromService, now
	default:
		p.forgetPrice()
	}
}

// TakeNamed makes the model with this name the one to use. Without a list, or
// if it is not on it, only the name is known.
func (p *Provider) TakeNamed(name string, list []Model, now time.Time) {
	if i := slices.IndexFunc(list, func(m Model) bool { return m.Name == name }); i >= 0 {
		p.Take(list[i], now)
	} else if name != p.Model {
		p.Take(Model{Name: name}, now)
	}
}

func (p *Provider) forgetPrice() {
	p.Priced, p.In, p.Out, p.UpTo, p.PriceFrom, p.PriceAt = false, 0, 0, false, "", time.Time{}
}

// TypeWindow is for a window that the operator typed. One that was only looked
// at stays what it was.
func (p *Provider) TypeWindow(n int) {
	if n != p.Window {
		p.Window, p.WindowFrom = n, Typed
	}
}

// TypeIn is for the price of what is sent.
func (p *Provider) TypeIn(v float64, now time.Time) {
	if p.Priced && v != p.In {
		p.typedPrice(now)
	}
	p.In = v
}

// TypeOut is for the price of what the model writes. With it, both are known.
func (p *Provider) TypeOut(v float64, now time.Time) {
	if !p.Priced || v != p.Out {
		p.typedPrice(now)
	}
	p.Out, p.Priced = v, true
}

func (p *Provider) typedPrice(now time.Time) {
	p.UpTo, p.PriceFrom, p.PriceAt = false, Typed, now
}

// Limits is how many requests and tokens a key may use, as the service wrote it
// beside an answer. It does not say there for how long they count. 0 is not
// known.
type Limits struct {
	Requests int64     `json:"requests,omitempty"`
	Tokens   int64     `json:"tokens,omitempty"`
	At       time.Time `json:"at,omitzero"` // when they were read
}

// Known reports whether the service said anything.
func (l Limits) Known() bool { return l.Requests > 0 || l.Tokens > 0 }

// ReadLimits takes the two numbers from the headers of an answer, and nothing
// else. OpenAI and Groq both document them under these names.
func ReadLimits(h http.Header) Limits {
	return Limits{Requests: limit(h, "X-Ratelimit-Limit-Requests"), Tokens: limit(h, "X-Ratelimit-Limit-Tokens")}
}

var wholeNumber = regexp.MustCompile(`^[1-9][0-9]{0,11}$`)

func limit(h http.Header, name string) int64 {
	v := h.Values(name)
	if len(v) != 1 || !wholeNumber.MatchString(v[0]) {
		return 0
	}
	n, _ := strconv.ParseInt(v[0], 10, 64)
	return n
}
