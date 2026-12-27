package burp

import (
	"encoding/json"
	"strings"
	"testing"
)

// The shape of these settings comes from settings that people saved and made
// public. All values are made up.
const (
	userOptions = `{"user_options": {"connections": {
		"platform_authentication": {"credentials": [], "do_platform_authentication": true, "prompt_on_authentication_failure": false},
		"socks_proxy": {"dns_over_socks": false, "host": "", "password": "", "port": 0, "use_proxy": false, "username": ""},
		"upstream_proxy": {"servers": []}}, "display": {"user_interface": {"font_size": 12}}}}`
	projectOptions = `{"project_options": {"connections": {
		"hostname_resolution": [{"enabled": true, "hostname": "app.acme.test", "ip_address": "10.0.0.9"}],
		"out_of_scope_requests": {"drop_all_out_of_scope": false, "exclude": [], "include": [], "scope_option": "suite"},
		"platform_authentication": {"credentials": [], "do_platform_authentication": true, "use_user_options": true},
		"socks_proxy": {"dns_over_socks": false, "host": "", "password": "", "port": 0, "use_proxy": false, "use_user_options": true, "username": ""},
		"timeouts": {"domain_name_resolution_timeout": 300000, "normal_timeout": 120000},
		"upstream_proxy": {"servers": [], "use_user_options": true}}}, "proxy": {"request_listeners": [{"listener_port": 8080}]}, "target": {"scope": {}}}`
)

var way = Way{"127.0.0.1", 40123, "rogue-abc", "a" + "-made-up-one"}

func read(t *testing.T, l Level, text string) Options {
	t.Helper()
	o, err := ReadOptions(l, text)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestBurpIsPointedAtTheProxy(t *testing.T) {
	bypass := strings.Replace(userOptions, `"use_proxy": false`, `"use_proxy": false, "host_bypass_list": [{"host": "10.0.0.1"}]`, 1)
	for name, x := range map[string]struct {
		level Level
		text  string
	}{"user": {User, userOptions}, "project": {Project, projectOptions}, "a list that skips the proxy": {User, bypass}} {
		o := read(t, x.level, x.text)
		if _, err := o.Goes(way); err == nil {
			t.Errorf("%s: it goes through the proxy already", name)
		}
		if o.Ours() {
			t.Errorf("%s: counts as Rogue's", name)
		}
		set := o.Through(way)
		now := read(t, x.level, set)
		if unread, err := now.Goes(way); err != nil || unread || !now.Ours() {
			t.Errorf("%s: %v %v\n%s", name, unread, err, set)
		}
		for _, bad := range []string{"10.0.0.1", "10.0.0.9", `"use_user_options":true`} {
			if strings.Contains(set, bad) {
				t.Errorf("%s: %s is still in %s", name, bad, set)
			}
		}
		if strings.Contains(x.text, "bypass") != strings.Contains(set, `"host_bypass_list":[]`) {
			t.Errorf("%s: %s", name, set)
		}
	}
}

func TestSettingsThatAreNotUnderstood(t *testing.T) {
	for name, x := range map[string]struct {
		level Level
		text  string
	}{
		"words":            {User, "User has disabled configuration editing"},
		"nothing":          {User, ""},
		"two":              {User, userOptions + userOptions},
		"the other level":  {User, projectOptions},
		"no connections":   {User, `{"user_options":{}}`},
		"no socks":         {User, strings.Replace(userOptions, "socks_proxy", "socks", 1)},
		"no upstream":      {User, strings.Replace(userOptions, "upstream_proxy", "upstream", 1)},
		"no servers":       {User, strings.Replace(userOptions, `"servers"`, `"proxies"`, 1)},
		"no list by hand":  {Project, strings.Replace(projectOptions, "hostname_resolution", "x", 1)},
		"text for a list":  {Project, strings.Replace(projectOptions, `"servers": []`, `"servers": ""`, 1)},
		"text for a port":  {User, strings.Replace(userOptions, `"port": 0`, `"port": "0"`, 1)},
		"no names":         {User, strings.Replace(userOptions, `"dns_over_socks"`, `"dns"`, 1)},
		"a new field":      {User, strings.Replace(userOptions, `"use_proxy": false`, `"use_proxy": false, "only_for": "x"`, 1)},
		"a bypass text":    {User, strings.Replace(userOptions, `"use_proxy": false`, `"use_proxy": false, "bypass": "x"`, 1)},
		"another resolver": {User, strings.Replace(userOptions, `"platform_authentication"`, `"dns_servers"`, 1)},
		"no override":      {Project, strings.Replace(projectOptions, `"servers": [], "use_user_options": true`, `"servers": []`, 1)},
		"an odd one":       {User, strings.Replace(userOptions, `"servers": []`, `"servers": [], "pac_file": "x"`, 1)},
	} {
		if o, err := ReadOptions(x.level, x.text); err == nil {
			t.Errorf("%s: accepted %+v", name, o)
		} else if strings.Contains(err.Error(), "disabled") {
			t.Errorf("%s: repeats Burp's words: %v", name, err)
		}
	}
}

func TestSettingsThatDidNotTake(t *testing.T) {
	good := read(t, Project, projectOptions).Through(way)
	for from, to := range map[string]string{
		`"use_proxy":true`: `"use_proxy":false`, `40123`: `40124`, "rogue-abc": "rogue-abd", `"dns_over_socks":true`: `"dns_over_socks":false`,
		"127.0.0.1": "127.0.0.2", `"servers":[]`: `"servers":[{"proxy_host":"a.test"}]`, `"hostname_resolution":[]`: `"hostname_resolution":[{}]`,
		`"use_user_options":false,"username"`: `"use_user_options":true,"username"`, way.Password: "another one",
		`"servers":[],"use_user_options":false`: `"servers":[],"use_user_options":true`,
	} {
		if !strings.Contains(good, from) {
			t.Fatalf("no %s in %s", from, good)
		}
		if _, err := read(t, Project, strings.Replace(good, from, to, 1)).Goes(way); err == nil {
			t.Errorf("%s was accepted", to)
		} else if strings.Contains(err.Error(), "another one") {
			t.Error("the message holds a password")
		}
	}
	for _, hidden := range []string{"", "***[ENCRYPTED]***abc", "********"} {
		if unread, err := read(t, Project, strings.Replace(good, way.Password, hidden, 1)).Goes(way); err != nil || !unread {
			t.Errorf("%q: %v, %v", hidden, unread, err)
		}
	}
}

func TestTheOldSettingsComeBack(t *testing.T) {
	word := "old" + "-word"
	text := strings.NewReplacer(`"password": ""`, `"password": "`+word+`"`, `"username": ""`, `"username": "me"`,
		`"servers": []`, `"servers": [{"destination_host": "*", "proxy_host": "proxy.test", "proxy_port": 3128, "password": "***[ENCRYPTED]***x"}]`).Replace(projectOptions)
	o := read(t, Project, text)
	if !o.HasPassword() || read(t, User, userOptions).HasPassword() {
		t.Error("passwords are not noticed")
	}
	back, lost := o.Back()
	if !lost || !strings.Contains(back, word) || strings.Contains(back, "ENCRYPTED") || !json.Valid([]byte(back)) {
		t.Errorf("%v %s", lost, back)
	}
	now := read(t, Project, back)
	if !now.Same(o) || now.Same(read(t, Project, projectOptions)) {
		t.Error("the comparison is wrong")
	}
	if back, lost := read(t, User, userOptions).Back(); lost || !read(t, User, back).Same(read(t, User, userOptions)) {
		t.Errorf("%v %s", lost, back)
	}
}

func FuzzOptions(f *testing.F) {
	f.Add(userOptions, true)
	f.Add(projectOptions, false)
	f.Fuzz(func(t *testing.T, text string, user bool) {
		level := Project
		if user {
			level = User
		}
		o, err := ReadOptions(level, text)
		if err != nil {
			return
		}
		now, err := ReadOptions(level, o.Through(way))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := now.Goes(way); err != nil {
			t.Fatal(err)
		}
	})
}
