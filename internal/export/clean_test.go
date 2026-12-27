package export

import (
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/redact"
)

func TestClean(t *testing.T) {
	h := redact.NewHider(map[string]string{"web": "Tr0ub4dor"})
	clean := Clean(h, func(s string) string { return strings.ReplaceAll(s, "acme.test", "DOMAIN-1") })
	for in, want := range map[string]string{
		"it is Tr0ub4dor at acme.test":                 "it is {{cred:web}} at DOMAIN-1",
		"it is \x1b[01;31m\x1b[KTr0u\x1b[m\x1b[Kb4dor": "it is {{cred:web}}",
		"\x1b[1mpass" + "word\x1b[0m=hunter2 ok":       "pass" + "word=[hidden] ok",
		"id AKIA" + "ABCDEFGHIJKLMNOP":                 "id [hidden]",
		"22/tcp open ssh":                              "22/tcp open ssh",
	} {
		if got := clean(in); got != want {
			t.Errorf("%q gives %q, not %q", in, got, want)
		}
	}
	if s := "pass" + "word=hunter2 \x1b[1m"; Clean(nil, nil)(s) != s {
		t.Error("something was hidden")
	}
}

func TestEvidence(t *testing.T) {
	clean := Clean(redact.NewHider(nil), nil)
	got, why := Evidence([]byte("a\tb\r\npass"+"word: x\r\n\x1b]52;c;eA==\a \u202egnp.exe\n"), clean)
	if want := "a\tb\npass" + "word: [hidden]\n\\u001b]52;c;eA==\\u0007 \\u202egnp.exe\n"; string(got) != want || why != "" {
		t.Errorf("%q %s", got, why)
	}
	for name, b := range map[string][]byte{"a picture": []byte("\x89PNG\r\n\x1a\n\x00\x00"), "16 bits": []byte("p\x00a\x00s\x00s\x00"), "too much": make([]byte, MostChecked+1), "noise": []byte("\xff\xfe\xfd\xfc")} {
		if got, why := Evidence(b, clean); got != nil || why == "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got, why := Evidence([]byte("a caf\xe9 in the old part of the town"), clean); why != "" || !strings.Contains(string(got), "caf\ufffd") {
		t.Errorf("%q %s", got, why)
	}
}
