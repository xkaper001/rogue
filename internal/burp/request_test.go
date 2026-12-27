package burp

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/cmdscan"
)

func one(content string) map[string]any {
	return map[string]any{"content": content, "targetHostname": "app.acme.test", "targetPort": 443, "usesHttps": true}
}

func with(m map[string]any, name string, v any) map[string]any {
	if v == nil {
		delete(m, name)
	} else {
		m[name] = v
	}
	return m
}

const plain = "GET /shop?id=1 HTTP/1.1\r\nHost: app.acme.test\r\nAccept: */*\r\n\r\n"

func TestReadsARequest(t *testing.T) {
	for _, content := range []string{
		plain, strings.ReplaceAll(plain, "\r\n", "\n"), strings.ReplaceAll(plain, "\r\n", `\r\n`), strings.ReplaceAll(plain, "\r\n", `\n`),
		strings.Replace(plain, "/shop", "https://app.acme.test/shop", 1), strings.Replace(plain, "/shop", "https://APP.acme.test:443/shop", 1),
		strings.Replace(plain, "Host: app.acme.test", "host: app.acme.test:443", 1),
	} {
		in := one(content)
		r, err := HTTP1(in)
		if err != nil {
			t.Errorf("%q: %v", content, err)
			continue
		}
		if r.Target.Host != "app.acme.test" || !r.Target.Web || r.Target.Ports[0] != 443 || r.Target.Path != "/shop?id=1" || r.Effects != 0 {
			t.Errorf("%q: %+v", content, r)
		}
		sent := in["content"].(string)
		if strings.Contains(sent, `\`) || !strings.HasSuffix(sent, "\r\n\r\n") || strings.Count(sent, "\n") != strings.Count(sent, "\r\n") {
			t.Errorf("what is sent is not what was read: %q", sent)
		}
	}
}

// Each of these could reach something else than its target.
func TestRefusesWhatCannotBeReadWithCertainty(t *testing.T) {
	for name, content := range map[string]string{
		"another host":              strings.Replace(plain, "Host: app", "Host: admin", 1),
		"two hosts":                 strings.Replace(plain, "Accept: */*", "Host: admin.acme.test", 1),
		"two equal hosts":           strings.Replace(plain, "Accept: */*", "Host: app.acme.test", 1),
		"a host in literal line":    strings.Replace(plain, "Accept: */*", `Accept: */*\r\nHost: admin.acme.test`, 1),
		"a host in literal \\n":     strings.Replace(plain, "Accept: */*", `Accept: */*\nHost: admin.acme.test`, 1),
		"a name cut by literal \\r": strings.Replace(plain, "Accept: */*", "Ho\\rst: admin.acme.test", 1),
		"a name cut by a real CR":   strings.Replace(plain, "Accept: */*", "Ho\rst: admin.acme.test", 1),
		"no host":                   strings.Replace(plain, "Host: app.acme.test\r\n", "", 1),
		"another port":              strings.Replace(plain, "Host: app.acme.test", "Host: app.acme.test:8443", 1),
		"absolute, another host":    strings.Replace(plain, "/shop", "https://admin.acme.test/shop", 1),
		"absolute, another port":    strings.Replace(plain, "/shop", "https://app.acme.test:8443/shop", 1),
		"absolute, not encrypted":   strings.Replace(plain, "/shop", "http://app.acme.test:443/shop", 1),
		"two slashes":               strings.Replace(plain, "/shop", "//admin.acme.test/shop", 1),
		"folded":                    strings.Replace(plain, "Accept: */*", "Accept: */*\r\n Host: x", 1),
		"space before the colon":    strings.Replace(plain, "Accept:", "Accept :", 1),
		"no colon":                  strings.Replace(plain, "Accept: */*", "Accept", 1),
		"letters that look alike":   strings.Replace(plain, "Accept", "Ноst", 1),
		"a control character":       strings.Replace(plain, "*/*", "*/*\x00", 1),
		"a tab":                     strings.Replace(plain, "Host: app", "Host:\tapp", 1),
		"three words":               strings.Replace(plain, "GET /shop", "GET /shop /admin", 1),
		"two spaces":                strings.Replace(plain, "GET /shop", "GET  /shop", 1),
		"no version":                strings.Replace(plain, " HTTP/1.1", "", 1),
		"another version":           strings.Replace(plain, "HTTP/1.1", "HTTP/2", 1),
		"connect":                   strings.Replace(plain, "GET /shop?id=1", "CONNECT app.acme.test:443", 1),
		"only headers":              strings.TrimSuffix(plain, "\r\n"),
		"a second request":          plain + strings.Replace(plain, "/shop", "/admin", 1),
		"a body without a length":   strings.Replace(plain, "GET", "POST", 1) + "a=b",
		"a wrong length":            strings.Replace(plain, "Accept: */*", "Content-Length: 1", 1) + "a=b",
		"an odd length":             strings.Replace(plain, "Accept: */*", "Content-Length: +3", 1) + "a=b",
		"two lengths":               strings.Replace(plain, "Accept: */*", "Content-Length: 3\r\nContent-Length: 3", 1) + "a=b",
		"chunks":                    strings.Replace(plain, "Accept: */*", "Transfer-Encoding: chunked", 1) + "0\r\n\r\n",
		"a body beyond ASCII":       strings.Replace(plain, "Accept: */*", "Content-Length: 2", 1) + "é",
		"an early end":              strings.Replace(plain, "Accept: */*", "Accept: */*\n\r\nHost: admin.acme.test", 1),
		"nothing":                   "",
	} {
		if r, err := HTTP1(one(content)); err == nil {
			t.Errorf("%s was read as %+v", name, r)
		}
	}
	for name, in := range map[string]map[string]any{
		"no name":        with(one(plain), "targetHostname", nil),
		"another name":   with(one(plain), "targetHostname", "admin.acme.test"),
		"odd name":       with(one(plain), "targetHostname", "app.acme.test/x"),
		"odd address":    with(one(plain), "targetHostname", "010.0.0.1"),
		"port as text":   with(one(plain), "targetPort", "443x"),
		"port 0":         with(one(plain), "targetPort", 0),
		"half a port":    with(one(plain), "targetPort", 443.5),
		"no https":       with(one(plain), "usesHttps", nil),
		"unknown field":  with(one(plain), "viaProxy", "10.0.0.1"),
		"content a list": with(one(plain), "content", []any{plain}),
	} {
		if r, err := HTTP1(in); err == nil {
			t.Errorf("%s was read as %+v", name, r)
		}
	}
}

func TestWhatARequestDoes(t *testing.T) {
	post := strings.Replace(strings.Replace(plain, "GET", "POST", 1), "Accept: */*", "Content-Length: 3", 1) + "a=b"
	word := "pass" + "word"
	login := strings.Replace(strings.Replace(plain, "GET", "POST", 1), "Accept: */*", "Content-Length: 10", 1) + word + "=x"
	for content, want := range map[string]cmdscan.Effect{
		plain: 0,
		post:  cmdscan.Exploits,
		strings.Replace(plain, "GET", "DELETE", 1):                            cmdscan.Exploits,
		strings.Replace(plain, "shop", "logout", 1):                           cmdscan.ChangesThings,
		strings.Replace(plain, "Accept: */*", "Authorization: Basic eDp5", 1): cmdscan.GuessesPasswords,
		login: cmdscan.Exploits | cmdscan.GuessesPasswords,
	} {
		r, err := HTTP1(one(content))
		if err != nil || r.Effects != want {
			t.Errorf("%q: %v %v", content, r.Effects, err)
		}
	}
}

func two() map[string]any {
	return map[string]any{
		"pseudoHeaders": map[string]any{"method": "GET", "path": "/shop?id=1", "scheme": "https", "authority": "app.acme.test"},
		"headers":       map[string]any{"accept": "*/*"}, "requestBody": "", "targetHostname": "app.acme.test", "targetPort": 443, "usesHttps": true,
	}
}

func pseudo(name string, v any) map[string]any {
	m := two()
	with(m["pseudoHeaders"].(map[string]any), name, v)
	return m
}

func header(name string, v any) map[string]any {
	m := two()
	with(m["headers"].(map[string]any), name, v)
	return m
}

func TestHTTP2(t *testing.T) {
	if r, err := HTTP2(two()); err != nil || r.Target.Host != "app.acme.test" || r.Target.Path != "/shop?id=1" || r.Effects != 0 {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := HTTP2(with(two(), "requestBody", "a=b")); err != nil || r.Effects != cmdscan.Exploits {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := HTTP2(header("host", "app.acme.test")); err != nil {
		t.Error(err)
	}
	for name, in := range map[string]map[string]any{
		"another authority":  pseudo("authority", "admin.acme.test"),
		"no authority":       pseudo("authority", nil),
		"another scheme":     pseudo("scheme", "http"),
		"another path":       pseudo("path", "https://admin.acme.test/"),
		"with and without :": pseudo(":authority", "admin.acme.test"),
		"unknown":            pseudo("protocol", "websocket"),
		"another host":       header("host", "admin.acme.test"),
		"host twice":         with(header("host", "app.acme.test"), "headers", map[string]any{"host": "app.acme.test", "Host": "app.acme.test"}),
		":authority again":   header(":authority", "admin.acme.test"),
		"a line in a value":  header("x", "a\r\nhost: admin.acme.test"),
		"literal line":       header("x", `a\r\nhost: admin.acme.test`),
		"a line in a name":   header("x\r\nhost", "admin.acme.test"),
		"odd length":         with(header("content-length", "9"), "requestBody", "abc"),
		"chunks":             header("transfer-encoding", "chunked"),
		"not a text":         header("x", 1),
		"no body field":      with(two(), "requestBody", nil),
	} {
		if r, err := HTTP2(in); err == nil {
			t.Errorf("%s was read as %+v", name, r)
		}
	}
}

func FuzzHTTP1(f *testing.F) {
	f.Add(plain)
	f.Add(strings.ReplaceAll(plain, "\r\n", `\r\n`))
	f.Fuzz(func(t *testing.T, content string) {
		in := one(content)
		if _, err := HTTP1(in); err != nil {
			return
		}
		sent := in["content"].(string)
		head, _, _ := strings.Cut(sent, "\r\n\r\n")
		hosts := 0
		for line := range strings.SplitSeq(head, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "host:") {
				hosts++
			}
		}
		if hosts != 1 || strings.Contains(head, `\r`) || strings.Contains(head, `\n`) {
			t.Fatalf("%q", sent)
		}
	})
}
