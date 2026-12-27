package burp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// Level is one of the two places where Burp keeps a setting. What a project says
// can override what the user's settings say.
type Level string

// The levels, named as Burp's own settings are.
const (
	User    Level = "user_options"
	Project Level = "project_options"
)

// Levels lists both, in the order in which Rogue sets them.
var Levels = []Level{User, Project}

func (l Level) String() string {
	if l == User {
		return "user settings"
	}
	return "project settings"
}

// Tools are the names of the tools that read and change this level.
func (l Level) Tools() (read, change string) { return "output_" + string(l), "set_" + string(l) }

const (
	connections = "connections"
	socks       = "socks_proxy"
	upstream    = "upstream_proxy"
	byHand      = "hostname_resolution"
	follows     = "use_user_options" // the project goes by the user's settings
)

// Options are the settings that decide where Burp's traffic goes, as Burp showed
// them. They may hold passwords, so they are never logged.
type Options struct {
	level    Level
	socks    map[string]any
	upstream map[string]any
	byHand   []any // nil if this level has no such list
}

// Way is a SOCKS proxy.
type Way struct {
	Host           string
	Port           int
	User, Password string
}

// ReadOptions reads what Burp shows of its settings. It knows their shape or it
// refuses: with a part that is missing or strange, nobody can say where Burp's
// traffic goes.
func ReadOptions(level Level, text string) (Options, error) {
	fail := func(format string, a ...any) (Options, error) {
		return Options{}, fmt.Errorf("the %s of Burp: %w", level, fmt.Errorf(format, a...))
	}
	var all map[string]any
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	if err := d.Decode(&all); err != nil {
		return fail("they are not shown as settings")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return fail("something follows them")
	}
	top, ok := all[string(level)].(map[string]any)
	if !ok {
		return fail("the part %s is missing", level.key())
	}
	c, ok := top[connections].(map[string]any)
	if !ok {
		return fail("the part %s is missing", level.key(connections))
	}
	o := Options{level: level}
	if o.socks, ok = c[socks].(map[string]any); !ok {
		return fail("the part %s is missing", level.key(connections, socks))
	}
	if o.upstream, ok = c[upstream].(map[string]any); !ok {
		return fail("the part %s is missing", level.key(connections, upstream))
	}
	switch list, there := c[byHand]; {
	case there:
		if o.byHand, ok = list.([]any); !ok {
			return fail("%s is not a list", level.key(connections, byHand))
		}
	case level == Project:
		return fail("the part %s is missing", level.key(connections, byHand))
	}
	for _, name := range sorted(c) {
		if name != socks && name != upstream && name != byHand && steers(name) {
			return fail("unknown part %s", level.key(connections, printed(name)))
		}
	}
	if err := o.known(); err != nil {
		return fail("%w", err)
	}
	return o, nil
}

func (l Level) key(names ...string) string {
	return strings.Join(append([]string{string(l)}, names...), ".")
}

// steers reports whether a setting sounds as if it decides where traffic goes.
func steers(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc([]string{"proxy", "proxies", "socks", "dns", "resol", "bypass", "host", "route", "direct", "interface", "vpn", "tunnel"},
		func(s string) bool { return strings.Contains(name, s) })
}

// known checks each field of the two parts.
func (o Options) known() error {
	want := map[string]any{"use_proxy": false, "host": "", "port": json.Number(""), "username": "", "dns_over_socks": false}
	if o.level == Project {
		want[follows] = false
	}
	for _, name := range sorted(want) {
		if v, there := o.socks[name]; !there {
			return fmt.Errorf("the part %s is missing", o.level.key(connections, socks, name))
		} else if fmt.Sprintf("%T", v) != fmt.Sprintf("%T", want[name]) {
			return fmt.Errorf("%s has an unknown shape", o.level.key(connections, socks, name))
		}
	}
	for _, name := range sorted(o.socks) {
		if _, ok := want[name]; ok || name == "password" || isBypass(name, o.socks[name]) {
			continue
		}
		return fmt.Errorf("unknown part %s", o.level.key(connections, socks, printed(name)))
	}
	if _, ok := o.upstream["servers"].([]any); !ok {
		return fmt.Errorf("the part %s is missing", o.level.key(connections, upstream, "servers"))
	}
	if _, ok := o.upstream[follows].(bool); ok != (o.level == Project) {
		return fmt.Errorf("%s has an unknown shape", o.level.key(connections, upstream, follows))
	}
	for _, name := range sorted(o.upstream) {
		if name != "servers" && name != follows {
			return fmt.Errorf("unknown part %s", o.level.key(connections, upstream, printed(name)))
		}
	}
	return nil
}

// isBypass finds the list of hosts that skip the SOCKS proxy. Newer versions of
// Burp have one, and its name is not documented.
func isBypass(name string, v any) bool {
	_, list := v.([]any)
	return list && strings.Contains(strings.ToLower(name), "bypass")
}

// Through is what to give the tool that changes this level, so that all traffic
// takes a proxy and nothing skips it.
func (o Options) Through(w Way) string {
	s := map[string]any{"use_proxy": true, "host": w.Host, "port": w.Port, "username": w.User, "password": w.Password, "dns_over_socks": true}
	for name, v := range o.socks {
		if isBypass(name, v) {
			s[name] = []any{}
		}
	}
	u := map[string]any{"servers": []any{}}
	if o.level == Project {
		s[follows], u[follows] = false, false
	}
	c := map[string]any{socks: s, upstream: u}
	if o.byHand != nil {
		c[byHand] = []any{}
	}
	return o.wrap(c)
}

func (o Options) wrap(c map[string]any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(map[string]any{string(o.level): map[string]any{connections: c}}) // plain values always work
	return strings.TrimSpace(b.String())
}

// Goes says why this level does not send everything through a proxy, or nil.
// unread is true if Burp does not show the password, so that nobody can tell
// whether it is right.
func (o Options) Goes(w Way) (unread bool, err error) {
	wrong := func(name string) (bool, error) {
		return false, fmt.Errorf("the %s of Burp: %s did not take the value that Rogue set", o.level, o.level.key(connections, name))
	}
	for name, want := range map[string]any{"use_proxy": true, "host": w.Host, "port": json.Number(fmt.Sprint(w.Port)), "username": w.User, "dns_over_socks": true} {
		if o.socks[name] != want {
			return wrong(socks)
		}
	}
	if o.level == Project && (o.socks[follows] != false || o.upstream[follows] != false) {
		return wrong(socks)
	}
	for name, v := range o.socks {
		if list, _ := v.([]any); isBypass(name, v) && len(list) > 0 {
			return wrong(socks + "." + printed(name))
		}
	}
	if list, _ := o.upstream["servers"].([]any); len(list) > 0 {
		return wrong(upstream)
	}
	if len(o.byHand) > 0 {
		return wrong(byHand)
	}
	switch p, _ := o.socks["password"].(string); {
	case p == w.Password:
		return false, nil
	case p == "" || masked(p):
		return true, nil
	}
	return wrong(socks + ".password")
}

// masked reports whether Burp shows something in place of a password.
func masked(p string) bool {
	return strings.HasPrefix(p, "***") || strings.Trim(p, "*•") == "" || strings.HasPrefix(p, "<") && strings.HasSuffix(p, ">")
}

// Ours reports whether this level points at a traffic proxy of Rogue, perhaps one
// that is long gone.
func (o Options) Ours() bool {
	user, _ := o.socks["username"].(string)
	return o.socks["use_proxy"] == true && o.socks["host"] == "127.0.0.1" && strings.HasPrefix(user, "rogue-")
}

// Back is what to give the tool that changes this level to have these settings
// again. lost is true if Burp did not show a password, which then stays empty.
func (o Options) Back() (text string, lost bool) {
	s := unmask(o.socks, &lost).(map[string]any)
	if _, there := s["password"]; !there {
		s["password"] = "" // or Rogue's own would stay
		lost = lost || s["username"] != ""
	}
	c := map[string]any{socks: s, upstream: unmask(o.upstream, &lost)}
	if o.byHand != nil {
		c[byHand] = o.byHand
	}
	return o.wrap(c), lost
}

// unmask empties each password that Burp did not show. Burp's server hides empty
// ones too, so only one that belongs to a name counts as lost.
func unmask(v any, lost *bool) any {
	switch v := v.(type) {
	case map[string]any:
		out := maps.Clone(v)
		for name, x := range v {
			if p, ok := x.(string); ok && isPassword(name) && p != "" && masked(p) {
				out[name] = ""
				*lost = *lost || v["username"] != ""
				continue
			}
			out[name] = unmask(x, lost)
		}
		return out
	case []any:
		out := slices.Clone(v)
		for i := range out {
			out[i] = unmask(out[i], lost)
		}
		return out
	}
	return v
}

func isPassword(name string) bool { return strings.Contains(strings.ToLower(name), "password") }

// Same reports whether two readings of a level say the same, apart from
// passwords.
func (o Options) Same(other Options) bool {
	plain := func(o Options) string {
		skip := func(name string, v any) any {
			if isPassword(name) {
				return ""
			}
			return v
		}
		s := change(o.socks, skip).(map[string]any)
		s["password"] = ""
		return o.wrap(map[string]any{socks: s, upstream: change(o.upstream, skip), byHand: append([]any{}, o.byHand...)})
	}
	return o.level == other.level && plain(o) == plain(other)
}

// HasPassword reports whether these settings hold one.
func (o Options) HasPassword() (has bool) {
	look := func(name string, v any) any {
		if p, ok := v.(string); ok && p != "" && isPassword(name) {
			has = true
		}
		return v
	}
	change(o.socks, look)
	change(o.upstream, look)
	return has
}

// change copies some JSON, and lets do replace each value that has a name.
func change(v any, do func(name string, v any) any) any {
	switch v := v.(type) {
	case map[string]any:
		out := maps.Clone(v)
		for name := range out {
			out[name] = change(do(name, out[name]), do)
		}
		return out
	case []any:
		out := slices.Clone(v)
		for i := range out {
			out[i] = change(out[i], do)
		}
		return out
	}
	return v
}

func sorted(m map[string]any) []string { return slices.Sorted(maps.Keys(m)) }

// printed keeps odd characters and long names of a server out of a message.
func printed(name string) string {
	name = strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '?'
	}, name)
	return name[:min(len(name), 40)]
}
