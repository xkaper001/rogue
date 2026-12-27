package export

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/export/exporttest"
)

func TestPDF(t *testing.T) {
	for _, s := range hostile {
		b, err := PDF(everywhere(s), now)
		if err != nil || !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.HasSuffix(bytes.TrimSpace(b), []byte("%%EOF")) {
			t.Fatalf("%q: %v", s, err)
		}
		for _, bad := range []string{"/JavaScript", "/JS", "/URI", "/Launch", "/OpenAction", "/Filespec", "/AcroForm"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%q made %s", s, bad)
			}
		}
	}
	d := append(everywhere("Привет, 中 café"), everywhere(strings.Repeat("long words and more ", 400))...)
	a, _ := PDF(d, now)
	b, _ := PDF(d, now)
	if !bytes.Equal(a, b) {
		t.Error("the same report gives another file")
	}
	text := exporttest.PDFText(t, a)
	for _, want := range []string{"Привет", "café", `\u4e2d`, "long words"} {
		if !strings.Contains(text, want) {
			t.Errorf("%s is missing in %.500s", want, text)
		}
	}
	if n := strings.Count(strings.Join(strings.Fields(text), " "), "long words and more"); n < 2*2000 {
		t.Errorf("text was lost: %d", n)
	}
}

func TestTheFontHasLetters(t *testing.T) {
	for r, want := range map[rune]bool{'a': true, 'é': true, 'Ж': true, 'Ω': true, '•': true, '–': true, '“': true, '中': false, 'ع': false, '😀': false} {
		if has()[r] != want {
			t.Errorf("%c: %v", r, !want)
		}
	}
	if n := Notices(); !strings.Contains(n, "SIL OPEN FONT LICENSE") || !strings.Contains(n, "Kurt Jung") {
		t.Error("a licence is missing")
	}
}
