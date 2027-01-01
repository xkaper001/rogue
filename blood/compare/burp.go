package main

import (
	"encoding/json"
	"strings"

	"github.com/xkaper001/rogue/internal/burp"
	"github.com/xkaper001/rogue/internal/cmdscan"
)

var (
	webHosts = []string{"app.acme.test", "app.acme.test", "app.acme.test", "APP.acme.test.", "10.0.0.5", "[2001:db8::1]", "2001:db8::1", "010.0.0.1", "admin.acme.test", "a b", ""}
	webHeads = []string{
		"GET /shop?id=1 HTTP/1.1\r\nHost: app.acme.test\r\nAccept: */*\r\n\r\n", "POST /login HTTP/1.1\r\nHost: app.acme.test:443\r\nContent-Length: 10\r\n\r\npassword=x",
		"GET https://app.acme.test:443/a/../b HTTP/1.0\nhost: app.acme.test\n\n", `DELETE /logout?pin=1 HTTP/1.1\r\nHost: 10.0.0.5\r\nAuthorization: Basic eDp5\r\n\r\n`, "GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n",
	}
	webBits = []string{"\r\n", "\n", "\r", `\r\n`, `\n`, `\r`, "\r\n\r\n", "\n\n", ":", " ", "\t", "é", "\x00", "Host: app.acme.test", "Host: admin.acme.test", "Content-Length: 0", "Transfer-Encoding: chunked", "/", "//", "?", "#", "@", "app.acme.test", "https://", "http://", ":443", "pwd=", "otp :", "%2e", "\\"}
)

func webInputs(make func(m *maker) map[string]any) func(m *maker) [][]string {
	return func(m *maker) (out [][]string) {
		for range 20000 {
			in := make(m)
			in["targetHostname"], in["usesHttps"] = m.pick(webHosts), m.rnd.IntN(5) > 0
			in["targetPort"] = []any{443, 443, 443, 443, 80, 0, 65536, 443.5, "443", nil}[m.rnd.IntN(10)]
			if m.rnd.IntN(20) == 0 {
				in[m.pick([]string{"tabName", "other"})] = m.pick([]string{"a", "é", "\n"})
			}
			b, err := json.Marshal(in)
			if err != nil {
				fail(err.Error())
			}
			out = append(out, []string{string(b)})
		}
		return out
	}
}

func oneInput(m *maker) map[string]any {
	s := m.pick(webHeads)
	if m.rnd.IntN(4) > 0 {
		s = valid(m.change(webHeads, webBits))
	}
	return map[string]any{"content": s}
}

func twoInput(m *maker) map[string]any {
	text := func(usual string, more ...string) string {
		if m.rnd.IntN(6) > 0 {
			return usual
		}
		return valid(m.change(append(more, usual), webBits))
	}
	pseudo := map[string]any{text("method"): text("GET", "POST", "CONNECT"), text("path"): text("/shop?id=1", "/logout"), text(":scheme"): text("https", "http"), text("authority"): text("app.acme.test", "10.0.0.5")}
	headers := map[string]any{text("accept", "host", "Host"): text("*/*", "app.acme.test"), text("host", "authorization"): text("app.acme.test", "10.0.0.5")}
	return map[string]any{"pseudoHeaders": pseudo, "headers": headers, "requestBody": text("", "a=b", "password: x")}
}

func webAnswers(read func(map[string]any) (burp.Request, error), why bool) func([]string) []string {
	return func(in []string) []string {
		var fields map[string]any
		d := json.NewDecoder(strings.NewReader(in[0]))
		d.UseNumber()
		if err := d.Decode(&fields); err != nil {
			return []string{"error"}
		}
		r, err := read(fields)
		switch {
		case err != nil && why:
			return []string{row("error", err)}
		case err != nil:
			return []string{"error"}
		}
		sent := ""
		if why {
			sent, _ = fields["content"].(string)
		}
		has := func(e cmdscan.Effect) bool { return r.Effects&e != 0 }
		return []string{row(r.Target, r.Target.Ports[0], r.Target.Path, has(cmdscan.GuessesPasswords), has(cmdscan.Exploits), has(cmdscan.ChangesThings), has(cmdscan.ManyPasswords), sent)}
	}
}
