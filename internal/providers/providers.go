// Package providers knows the AI services the operator chose: where they are,
// which key they take and what they may cost. It never sends anything about the
// operator's work.
package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
)

// Where a key is kept.
const (
	KeyInKeychain    = "keychain"
	KeyInEnvironment = "environment"
	NoKey            = "none"
)

// The usual limits. See docs/05-agent-and-decisions.md.
const (
	DefaultJobLimit   = 5.0
	DefaultMonthLimit = 40.0
	DefaultJobTokens  = 1_000_000
	DefaultWindow     = 128_000
	smallestWindow    = 8_000
)

// Thinking lists the reasoning levels. The first leaves it to the service.
var Thinking = []string{"", "low", "medium", "high"}

// Provider is an AI service with one model.
type Provider struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Model    string `json:"model"`
	KeyFrom  string `json:"key_from"`
	KeyID    string `json:"key_id,omitempty"`   // for KeyInKeychain. A new key has a new one
	Variable string `json:"variable,omitempty"` // for KeyInEnvironment
	Window   int    `json:"window"`             // tokens it reads at once
	Thinking string `json:"thinking,omitempty"`

	Priced     bool    `json:"priced"` // the two prices are known. They can be 0
	In         float64 `json:"in"`     // dollars for a million tokens sent
	Out        float64 `json:"out"`    // the same, for tokens it writes
	JobLimit   float64 `json:"job_limit"`
	MonthLimit float64 `json:"month_limit"`
	JobTokens  int64   `json:"job_tokens"` // the limit without a price

	Tested  time.Time `json:"tested,omitzero"`
	Default bool      `json:"default,omitempty"`
}

// Fill sets what was not answered to the usual values.
func (p *Provider) Fill() {
	if p.Window == 0 {
		p.Window = DefaultWindow
	}
	if p.JobLimit == 0 {
		p.JobLimit = DefaultJobLimit
	}
	if p.MonthLimit == 0 {
		p.MonthLimit = DefaultMonthLimit
	}
	if p.JobTokens == 0 {
		p.JobTokens = DefaultJobTokens
	}
}

// Check reports what is wrong with a provider.
func (p Provider) Check() error {
	if a, err := CleanAddress(p.Address); err != nil {
		return err
	} else if a != p.Address {
		return errors.New("the address is not written as Rogue saves it")
	}
	switch {
	case strings.TrimSpace(p.Model) == "":
		return errors.New("choose a model")
	case p.Window < smallestWindow:
		return fmt.Errorf("a model that reads fewer than %d tokens at once is too small for the agent", smallestWindow)
	case p.In < 0 || p.Out < 0:
		return errors.New("a price cannot be below zero")
	case p.JobLimit <= 0 || p.MonthLimit <= 0 || p.JobTokens <= 0:
		return errors.New("a limit must be more than zero")
	case !slices.Contains(Thinking, p.Thinking):
		return errors.New("choose low, medium or high")
	case p.KeyFrom != KeyInKeychain && p.KeyFrom != KeyInEnvironment && p.KeyFrom != NoKey:
		return errors.New("say where the key is")
	}
	return nil
}

// Host is the name of the service, as people know it.
func (p Provider) Host() string {
	u, err := url.Parse(p.Address)
	if err != nil {
		return p.Address
	}
	return u.Host
}

// Cost is the price of a call in dollars. It is 0 without a price.
func (p Provider) Cost(in, out int64) float64 {
	return (float64(in)*p.In + float64(out)*p.Out) / 1e6
}

// Local reports whether the service runs on this computer.
func (p Provider) Local() bool {
	u, err := url.Parse(p.Address)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return u.Hostname() == "localhost" || err == nil && a.IsLoopback()
}

// CleanAddress checks where a service is. Everything the agent knows goes there,
// so plain HTTP is only for this computer and private networks.
func CleanAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("type the address, such as https://api.example.com/v1")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("this is not a web address")
	}
	if u.User != nil {
		return "", errors.New("leave the name and password out of the address. The next page asks for the key")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("leave out everything from the ? or # on")
	}
	switch u.Scheme {
	case "https":
	case "http":
		a, err := netip.ParseAddr(u.Hostname())
		if u.Hostname() != "localhost" && (err != nil || !a.IsLoopback() && !a.IsPrivate()) {
			return "", errors.New("use https, or others on the way can read everything you send. Plain http is only for this computer and private addresses")
		}
	default:
		return "", errors.New("the address must start with https:// or http://")
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimSuffix(u.String(), "/chat/completions"), nil
}

const service = "rogue"

func keyName(id string) string { return "ai/" + id }

// SaveKey puts a key in the system's keychain.
func SaveKey(id, key string) error {
	if key = strings.TrimSpace(key); key == "" {
		return errors.New("type the key")
	}
	if strings.ContainsFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("a key has no spaces or special letters in it. Copy it again")
	}
	if err := keyring.Set(service, keyName(id), key); err != nil {
		return fmt.Errorf("saving to the keychain: %w", err)
	}
	return nil
}

// ForgetKey removes a key from the keychain.
func ForgetKey(id string) error {
	if err := keyring.Delete(service, keyName(id)); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("removing the key from the keychain: %w", err)
	}
	return nil
}

var variable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// GoodVariable reports whether s can be the name of an environment variable.
func GoodVariable(s string) bool { return variable.MatchString(s) }

// ReadKey finds the key of a provider.
func (p Provider) ReadKey() (string, error) {
	switch p.KeyFrom {
	case NoKey:
		return "", nil
	case KeyInEnvironment:
		if key := strings.TrimSpace(os.Getenv(p.Variable)); key != "" {
			return key, nil
		}
		return "", fmt.Errorf("the variable %s, which should hold the key, is not set", p.Variable)
	}
	key, err := keyring.Get(service, keyName(p.KeyID))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errors.New("the key is not in the keychain any more. Add it again in Settings, AI providers")
	} else if err != nil {
		return "", fmt.Errorf("reading the key from the keychain: %w", err)
	}
	return key, nil
}

// Client is how every request to a service is made. It never follows a redirect,
// because that could take the key and the case somewhere else.
func Client() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	t.ResponseHeaderTimeout = 5 * time.Minute // a slow model on this computer thinks for a while
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("the service sent Rogue to another address, which it does not follow. Check the address")
	}}
}

// Model is one the key can use.
type Model struct {
	Name   string
	Window int // 0 if the service does not say
}

const maxList = 8 << 20

// Models asks a service for its models. Nothing about the operator's work is sent.
func (p Provider) Models(ctx context.Context) ([]Model, error) {
	key, err := p.ReadKey()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Address+"/models", nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "rogue")
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	client := Client()
	defer client.CloseIdleConnections()
	res, err := client.Do(r)
	if err != nil {
		return nil, Explain(0, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, Explain(res.StatusCode, nil)
	}
	var list struct {
		Data []struct {
			ID      string `json:"id"`
			Context int    `json:"context_length"`
			Window  int    `json:"context_window"`
			Most    int    `json:"max_model_len"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxList)).Decode(&list); err != nil {
		return nil, errors.New("the service did not answer with a list of models. Check the address, which often ends in /v1")
	}
	var out []Model
	for _, m := range list.Data {
		if m.ID != "" {
			out = append(out, Model{m.ID, max(m.Context, m.Window, m.Most, 0)})
		}
	}
	slices.SortFunc(out, func(a, b Model) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// Explain says in plain words why a service did not do what it was asked. What
// the service wrote is left out, because it can repeat what was sent to it.
func Explain(status int, err error) error {
	var dns *net.DNSError
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return errors.New("the service did not accept the key")
	case status == http.StatusPaymentRequired:
		return errors.New("the service says there is no money left on the account")
	case status == http.StatusNotFound:
		return errors.New("the service does not know this address or model")
	case status == http.StatusTooManyRequests:
		return errors.New("the service is busy, or your limit with it was reached. Try again later")
	case status >= 500:
		return fmt.Errorf("the service has a problem of its own (%d). Try again later", status)
	case status != 0:
		return fmt.Errorf("the service refused the request (%d)", status)
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the service did not answer in time")
	case errors.As(err, &dns):
		return errors.New("no computer with that name was found. Check the address and your internet connection")
	case err != nil:
		// Only what this computer noticed is repeated.
		var u *url.Error
		if errors.As(err, &u) {
			return fmt.Errorf("the service could not be reached: %w", u.Err) // the address is on the screen already
		}
		return errors.New("the service stopped with an error")
	}
	return nil
}
