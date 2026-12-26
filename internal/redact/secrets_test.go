package redact

import (
	"strings"
	"testing"
	"time"
)

// Every secret here is made up. They are joined from parts, so that tools which
// look for leaked keys do not stop at this file.
func TestSecrets(t *testing.T) {
	b32 := strings.Repeat("0a1B", 8)
	h32 := strings.Repeat("0a1b", 8)
	for in, want := range map[string]string{
		"Signed in to 10.0.0.5\npassword: hunter2\nok":             "Signed in to 10.0.0.5\npassword: [hidden]\nok",
		"password: correct horse battery":                          "password: [hidden]",
		"DB_PASSWORD=abc,def;x next":                               "DB_PASSWORD=[hidden] next",
		`{"password":"a\\b","host":"10.0.0.5"}`:                    `{"password":"[hidden]","host":"10.0.0.5"}`,
		`{\"password\":\"abc\",\"a\":1}`:                           `{\"password\":\"[hidden]\",\"a\":1}`,
		`user=bob&passwd=x%26y&go=1`:                               `user=bob&passwd=[hidden]&go=1`,
		`$db_pass = 'S3cret!';`:                                    `$db_pass = '[hidden]';`,
		`'api_key' => "abc123",`:                                   `'api_key' => "[hidden]",`,
		`{"password": "abc", "host": "10.0.0.5"}`:                  `{"password": "[hidden]", "host": "10.0.0.5"}`,
		"<password>abc</password>":                                 "<password>[hidden]</password>",
		`<input name="csrf_token" value="abc123">`:                 `<input name="csrf_token" value="[hidden]">`,
		"PASS: all tests, bypass: yes, compass=north":              "PASS: [hidden]",
		"bypass: yes, compass=north":                               "bypass: yes, compass=north",
		"tool --password hunter2 -v":                               "tool --password [hidden] -v",
		"mysql -u root -phunter2 -h 10.0.0.5":                      "mysql -u root -p[hidden] -h 10.0.0.5",
		"hydra -l admin -P /usr/share/words.txt x":                 "hydra -l admin -P /usr/share/words.txt x",
		"curl -u admin:" + "hunter2 http://10.0.0.5/":              "curl -u admin:[hidden] http://10.0.0.5/",
		"ftp://bob:hunter2@10.0.0.5/":                              "ftp://bob:[hidden]@10.0.0.5/",
		"SMB 10.0.0.5 445 DC1 [+] corp\\admin:Summer 26! (Pwn3d!)": "SMB 10.0.0.5 445 DC1 [+] corp\\admin:[hidden] (Pwn3d!)",
		"[22][ssh] host: 10.0.0.5   login: root   password: a b":   "[22][ssh] host: 10.0.0.5   login: root   password: [hidden]",

		"Authorization: Basic YWRtaW46YWRtaW4=\r\nHost: x": "Authorization: [hidden]\r\nHost: x",
		`curl -H 'Authorization: Bearer abc' http://x/`:    `curl -H 'Authorization: [hidden]' http://x/`,
		`"Set-Cookie": "sid=1; Path=/", "a": 1`:            `"Set-Cookie": "[hidden]", "a": 1`,
		"Set-Cookie: sid=abc; HttpOnly":                    "Set-Cookie: [hidden]",
		"bearer authentication is used":                    "bearer authentication is used",
		"bearer aBc123DeF456":                              "bearer [hidden]",
		"Basic authentication, realm=x":                    "Basic authentication, realm=x",
		"WWW-Authenticate: Basic realm=\"x\"":              "WWW-Authenticate: Basic realm=\"x\"",

		"-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n-----END OPENSSH " + "PRIVATE KEY-----\nafter": "[hidden]\nafter",
		"x -----BEGIN " + "PRIVATE KEY-----\nabc\ndef":                                                 "x [hidden]",
		"-----BEGIN PUBLIC KEY-----\nabc":                                                              "-----BEGIN PUBLIC KEY-----\nabc",
		"id AKIA" + "ABCDEFGHIJKLMNOP end":                                                             "id [hidden] end",
		"ghp_" + b32 + " x":                                                                            "[hidden] x",
		"key is sk-" + b32:                                                                             "key is [hidden]",
		"at eyJ" + "hbGciOi.eyJzdWIi.c2ln, ok":                                                         "at [hidden], ok",

		"root:$6$salt$abcDEF/.:19000:0":                   "root:[hidden]:19000:0",
		"admin:500:" + h32 + ":" + h32 + ":::":            "admin:500:[hidden]:[hidden]:::",
		"bob::CORP:1122334455667788:" + h32 + ":0101 end": "[hidden] end",
		"mail bob@acme.test or root@10.0.0.5":             "mail [hidden] or root@10.0.0.5",

		"password={{cred:lab}} -v":                      "password={{cred:lab}} -v",
		"password: [hidden]":                            "password: [hidden]",
		"22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0": "22/tcp open ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0",
		"Anonymous FTP login allowed (FTP code 230)":    "Anonymous FTP login allowed (FTP code 230)",
	} {
		got := Secrets(in)
		if got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if again := Secrets(got); again != got {
			t.Errorf("a second time gives %q, after %q", again, got)
		}
	}
}

func TestSecretsAreQuick(t *testing.T) {
	for _, part := range []string{"a", "password", "password=", "token:", "=", "name=password ", "-----BEGIN " + "PRIVATE KEY-----", "a.", "a@", "a@a.", "://", "hydra ", " -p", "net x", "0", ":", "<token>", `\`, `"cookie":"`, "$1$", "::"} {
		start := time.Now()
		Secrets(strings.Repeat(part, (1<<13)/len(part)))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("8 KB of %q took %s", part, d)
		}
	}
}

func FuzzSecrets(f *testing.F) {
	for _, s := range []string{"password: x", "token=[hidden]", `"api_key":"a\"b"`, "Cookie: a=b", "a:b@c.de"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := Secrets("Password: hunter2-made-up\n" + s); strings.Contains(strings.TrimSuffix(got, s), "hunter2") {
			t.Errorf("%q", got)
		}
	})
}
