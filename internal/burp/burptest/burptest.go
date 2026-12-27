// Package burptest is a made-up Burp for tests. It keeps settings as the real one
// does, and sends requests only through the SOCKS proxy they name. A request that
// would leave directly is written down and goes nowhere.
package burptest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/mcp"
)

// UserOptions and ProjectOptions have the shape of settings that people saved and
// made public. All values are made up.
const (
	UserOptions = `{"user_options": {"connections": {
		"platform_authentication": {"credentials": [], "do_platform_authentication": true, "prompt_on_authentication_failure": false},
		"socks_proxy": {"dns_over_socks": false, "host": "", "password": "", "port": 0, "use_proxy": false, "username": ""},
		"upstream_proxy": {"servers": []}}, "display": {"user_interface": {"font_size": 12}}}}`
	ProjectOptions = `{"project_options": {"connections": {
		"hostname_resolution": [{"enabled": true, "hostname": "app.acme.test", "ip_address": "10.0.0.9"}],
		"out_of_scope_requests": {"drop_all_out_of_scope": false, "exclude": [], "include": [], "scope_option": "suite"},
		"platform_authentication": {"credentials": [], "do_platform_authentication": true, "use_user_options": true},
		"socks_proxy": {"dns_over_socks": false, "host": "", "password": "", "port": 0, "use_proxy": false, "use_user_options": true, "username": ""},
		"timeouts": {"domain_name_resolution_timeout": 300000, "normal_timeout": 120000},
		"upstream_proxy": {"servers": [], "use_user_options": true}}}, "proxy": {"request_listeners": [{"listener_port": 8080}]}, "target": {"scope": {}}}`
)

// Tools are the names of the tools it answers.
var Tools = []string{"send_http1_request", "send_http2_request", "create_repeater_tab", "send_to_intruder", "get_proxy_http_history", "base64_encode",
	"output_user_options", "output_project_options", "set_user_options", "set_project_options"}

// Burp is one. Change its fields with Set.
type Burp struct {
	mu      sync.Mutex
	levels  map[string]map[string]any
	open    map[string]net.Conn // connections it uses again
	direct  []string
	calls   []string
	changes int

	Locked bool // changing settings is off. It says so, but not as an error
	Hides  bool // it shows no passwords
	Eats   bool // the project's settings do not change
	Denies bool // the operator says no to each request
	Leaks  bool // requests skip the proxy, whatever the settings say
	Keeps  bool // it uses connections again
}

// New has the settings of a fresh Burp.
func New() *Burp {
	b := &Burp{levels: map[string]map[string]any{}, open: map[string]net.Conn{}}
	for level, text := range map[string]string{"user_options": UserOptions, "project_options": ProjectOptions} {
		var v map[string]any
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			panic(err)
		}
		b.levels[level] = v
	}
	return b
}

// Set changes it.
func (b *Burp) Set(change func(*Burp)) { b.mu.Lock(); defer b.mu.Unlock(); change(b) }

// Text is one level as it really is.
func (b *Burp) Text(level string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, _ := json.Marshal(b.levels[level])
	return string(t)
}

// Change sets one of the network settings, as the operator does in Burp.
func (b *Burp) Change(level, part, name string, v any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.part(level, part)[name] = v
}

func (b *Burp) part(level, part string) map[string]any {
	top, _ := b.levels[level][level].(map[string]any)
	c, _ := top["connections"].(map[string]any)
	p, _ := c[part].(map[string]any)
	return p
}

// Direct lists the requests that did not take the proxy.
func (b *Burp) Direct() []string { b.mu.Lock(); defer b.mu.Unlock(); return slices.Clone(b.direct) }

// Calls lists the tools that were used, in order.
func (b *Burp) Calls() []string { b.mu.Lock(); defer b.mu.Unlock(); return slices.Clone(b.calls) }

// Changes counts how often a tool was asked to change settings.
func (b *Burp) Changes() int { b.mu.Lock(); defer b.mu.Unlock(); return b.changes }

// Call answers a tool.
func (b *Burp) Call(ctx context.Context, tool string, in json.RawMessage) (mcp.Result, error) {
	say := func(s string) (mcp.Result, error) { return mcp.Result{Text: s}, nil }
	b.mu.Lock()
	b.calls = append(b.calls, tool)
	b.mu.Unlock()
	switch tool {
	case "output_user_options", "output_project_options":
		return say(b.show(strings.TrimPrefix(tool, "output_")))
	case "set_user_options", "set_project_options":
		return b.change(strings.TrimPrefix(tool, "set_"), in)
	case "send_http1_request", "send_http2_request":
		if b.Denies {
			return say("Send HTTP request denied by Burp Suite")
		}
		var x struct {
			Content string `json:"content"`
			Host    string `json:"targetHostname"`
			Port    int    `json:"targetPort"`
		}
		if err := json.Unmarshal(in, &x); err != nil {
			return mcp.Result{Failed: true, Text: err.Error()}, nil
		}
		return say(b.Send(ctx, x.Host, x.Port, "sent "+x.Content))
	}
	return say("said by " + tool)
}

func (b *Burp) show(level string) string {
	text := b.Text(level)
	if b.Hides { // the empty ones too
		text = regexp.MustCompile(`"password":"[^"]*"`).ReplaceAllString(text, `"password":"*****"`)
	}
	return text
}

func (b *Burp) change(level string, in json.RawMessage) (mcp.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.changes++
	if b.Locked {
		return mcp.Result{Text: "User has disabled configuration editing. They can enable it in the MCP tab in Burp."}, nil
	}
	var x struct{ JSON string }
	var v map[string]any
	if json.Unmarshal(in, &x) != nil || json.Unmarshal([]byte(x.JSON), &v) != nil {
		return mcp.Result{Failed: true, Text: "bad settings"}, nil
	}
	if !b.Eats || level == "user_options" {
		merge(b.levels[level], v)
	}
	return mcp.Result{Text: "configuration has been applied"}, nil
}

func merge(into, from map[string]any) {
	for k, v := range from {
		if m, ok := v.(map[string]any); ok {
			if old, ok := into[k].(map[string]any); ok {
				merge(old, m)
				continue
			}
		}
		into[k] = v
	}
}

// Send sends something as Burp does, also for the operator's own browsing, and
// returns what came back.
func (b *Burp) Send(ctx context.Context, host string, port int, text string) string {
	to := net.JoinHostPort(host, strconv.Itoa(port))
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.part("project_options", "socks_proxy")
	if s["use_user_options"] != false {
		s = b.part("user_options", "socks_proxy")
	}
	if b.Leaks || s["use_proxy"] != true {
		b.direct = append(b.direct, to)
		return "HTTP/1.1 200 OK\r\n\r\ndirectly"
	}
	if up := b.upstream(); up != nil { // the SOCKS proxy only leads to the other proxy
		c, err := through(ctx, s, fmt.Sprint(up["proxy_host"]), port)
		if err != nil {
			return "<no response>"
		}
		_ = c.Close()
		return "HTTP/1.1 200 OK\r\n\r\nover another proxy"
	}
	c := b.open[to]
	if c == nil {
		var err error
		if c, err = through(ctx, s, host, port); err != nil {
			return "<no response>"
		}
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(text))
	_, err1 := io.WriteString(c, text)
	_, err2 := io.ReadFull(c, got)
	if err := errors.Join(err1, err2); err != nil || !b.Keeps {
		_ = c.Close()
		delete(b.open, to)
		if err != nil {
			return "<no response>"
		}
	} else {
		b.open[to] = c
	}
	return "HTTP/1.1 200 OK\r\n\r\n" + string(got)
}

// upstream is the first upstream proxy, if there is one.
func (b *Burp) upstream() map[string]any {
	u := b.part("project_options", "upstream_proxy")
	if u["use_user_options"] != false {
		u = b.part("user_options", "upstream_proxy")
	}
	list, _ := u["servers"].([]any)
	if len(list) == 0 {
		return nil
	}
	up, _ := list[0].(map[string]any)
	return up
}

// through connects over the SOCKS proxy of some settings.
func through(ctx context.Context, s map[string]any, host string, port int) (net.Conn, error) {
	at := net.JoinHostPort(fmt.Sprint(s["host"]), fmt.Sprint(s["port"]))
	c, err := new(net.Dialer).DialContext(ctx, "tcp", at)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	user, word := fmt.Sprint(s["username"]), fmt.Sprint(s["password"])
	b := append([]byte{5, 1, 2, 1, byte(len(user))}, user...)
	b = append(append(b, byte(len(word))), word...)
	b = append(append(b, 5, 1, 0, 3, byte(len(host))), host...)
	_, _ = c.Write(binary.BigEndian.AppendUint16(b, uint16(port)))
	var got [14]byte
	if _, err := io.ReadFull(c, got[:]); err != nil || got[5] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("the proxy said %d: %w", got[5], errors.Join(err, errors.New("no connection")))
	}
	return c, nil
}
