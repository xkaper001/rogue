package redact

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"os/exec"
	"strings"
	"testing"
)

func TestFillKeepsValuesOutOfTheCommand(t *testing.T) {
	values := map[string]string{"admin": `p'a"s$s w*rd\{}` + "`id`", "tok": "abc123xyz"}
	for _, command := range []string{
		`printf '%s\n' {{cred:admin}}`,
		`printf '%s\n' "x{{cred:admin}}y"`,
		`printf '%s\n' 'x{{cred:admin}}y'`,
		`printf '%s\n' admin:{{cred:admin}}@host`,
		`printf '%s\n' 'Authorization: Bearer {{cred:tok}}' "{{cred:admin}}{{cred:tok}}"`,
		`printf '%s\n' plain`,
	} {
		script, env, err := Fill(command, values)
		if err != nil {
			t.Errorf("%s: %v", command, err)
			continue
		}
		if strings.Contains(script, "{{") || strings.Contains(script, "abc123xyz") || strings.Contains(script, "p'a") {
			t.Errorf("%s became %s", command, script)
		}
		cmd := exec.Command("bash", "--noprofile", "--norc", "-c", script)
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.CombinedOutput()
		// The words of the command must be the same, with the values in place.
		want, err2 := exec.Command("bash", "--noprofile", "--norc", "-c", command).CombinedOutput()
		expected := string(want)
		for name, v := range values {
			expected = strings.ReplaceAll(expected, Placeholder(name), v)
		}
		if err != nil || err2 != nil || string(out) != expected {
			t.Errorf("%s\n got %q\nwant %q (%v)", script, out, expected, err)
		}
	}
	if _, _, err := Fill(`curl -u {{cred:nobody}} x`, values); err == nil {
		t.Error("a credential that does not exist was filled in")
	}
	if _, _, err := Fill(`curl {{cred:admin`, values); err == nil {
		t.Error("a broken placeholder went through")
	}
}

func TestHiderFindsEveryForm(t *testing.T) {
	const secret = "s3cr3t/pass+word"
	h := NewHider(map[string]string{"admin": secret, "short": "ab"})
	for _, text := range []string{
		secret, "user:" + secret + "@", url.QueryEscape(secret), url.PathEscape(secret),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+secret)),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("a:"+secret)),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("ad:"+secret+"\n")),
		strings.ReplaceAll(secret, "/", `\/`),
	} {
		got, found := h.Hide("before " + text + " after")
		if !found || strings.Contains(got, secret) || !strings.Contains(got, "{{cred:admin}}") || !strings.HasPrefix(got, "before ") || !strings.HasSuffix(got, " after") {
			t.Errorf("%q became %q", text, got)
		}
	}
	if got, found := h.Hide("nothing here"); found || got != "nothing here" {
		t.Errorf("%q %v", got, found)
	}
	// Two letters are everywhere, so hiding them would only ruin the text.
	if got, _ := h.Hide("about"); got != "about" {
		t.Errorf("%q", got)
	}
}

func TestLongerValuesAreHiddenFirst(t *testing.T) {
	h := NewHider(map[string]string{"a": "hunter2", "b": "hunter2-prod"})
	if got, _ := h.Hide("hunter2-prod hunter2"); got != "{{cred:b}} {{cred:a}}" {
		t.Error(got)
	}
}

func TestStreamHidesAcrossPieces(t *testing.T) {
	const secret = "correct-horse-battery"
	h := NewHider(map[string]string{"x": secret})
	text := "aaa " + secret + " bbb " + base64.StdEncoding.EncodeToString([]byte("u:"+secret)) + " ccc\nlast"
	for size := 1; size < len(text); size++ {
		var out bytes.Buffer
		s := h.Stream(&out)
		for i := 0; i < len(text); i += size {
			if _, err := s.Write([]byte(text[i:min(i+size, len(text))])); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		want, _ := h.Hide(text)
		if out.String() != want || !s.Found() {
			t.Fatalf("pieces of %d: %q, want %q", size, out.String(), want)
		}
	}
	var out bytes.Buffer
	s := NewHider(nil).Stream(&out)
	_, _ = s.Write([]byte("plain"))
	if out.String() != "plain" || s.Found() {
		t.Errorf("%q", out.String())
	}
}
