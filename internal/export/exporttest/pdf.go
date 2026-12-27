// Package exporttest reads exports back, for tests.
package exporttest

import (
	"bytes"
	"compress/zlib"
	"io"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

var (
	streams = regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`)
	shown   = regexp.MustCompile(`(?s)\(((?:[^\\()]|\\.)*)\) ?Tj`)
	escaped = strings.NewReplacer(`\\`, `\`, `\(`, "(", `\)`, ")", `\r`, "\r")
)

// PDFText is the text that a PDF from package export shows, line by line, and
// after that all of it on one line.
func PDFText(t testing.TB, pdf []byte) string {
	t.Helper()
	var lines []string
	for _, s := range streams.FindAllSubmatch(pdf, -1) {
		r, err := zlib.NewReader(bytes.NewReader(s[1]))
		if err != nil {
			continue
		}
		page, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range shown.FindAllSubmatch(page, -1) {
			b := []byte(escaped.Replace(string(m[1])))
			var units []uint16
			for ; len(b) > 1; b = b[2:] {
				units = append(units, uint16(b[0])<<8|uint16(b[1]))
			}
			lines = append(lines, string(utf16.Decode(units)))
		}
	}
	if len(lines) == 0 {
		t.Fatal("the PDF has no text")
	}
	return strings.Join(lines, "\n") + "\n" + strings.Join(lines, " ") + "\n" + strings.Join(lines, "")
}
