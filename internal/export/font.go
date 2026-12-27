package export

import (
	_ "embed" // the font is part of the program
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
)

// Noto Sans holds Latin, Greek, Cyrillic and Devanagari letters.
var (
	//go:embed font/NotoSans-Regular.ttf
	regular []byte
	//go:embed font/NotoSans-Bold.ttf
	bold []byte
	//go:embed notices/noto-sans.txt
	fontNotice string
	//go:embed notices/fpdf.txt
	pdfNotice string
)

// Notices are the licences of the font and of what writes the PDFs. Both ask to
// come with the program.
func Notices() string {
	return "Noto Sans, the font in PDFs\n\n" + fontNotice + "\n\nfpdf, which writes PDFs\n\n" + pdfNotice
}

// has lists the characters that both fonts can draw.
var has = sync.OnceValue(func() map[rune]bool {
	a, b := letters(regular), letters(bold)
	for r := range a {
		if !b[r] {
			delete(a, r)
		}
	}
	return a
})

// letters reads which characters a TrueType font has. The font is our own, so
// anything unexpected only means that a character counts as missing.
func letters(font []byte) map[rune]bool {
	out := map[rune]bool{}
	u16 := func(at int) int {
		if at < 0 || at+2 > len(font) {
			return 0
		}
		return int(binary.BigEndian.Uint16(font[at:]))
	}
	u32 := func(at int) int { return u16(at)<<16 | u16(at+2) }
	cmap := 0
	for i := range u16(4) {
		if at := 12 + 16*i; at+4 <= len(font) && string(font[at:at+4]) == "cmap" {
			cmap = u32(at + 8)
		}
	}
	for i := range u16(cmap + 2) {
		t := cmap + u32(cmap+4+8*i+4)
		if u16(t) != 4 { // the format that every font has
			continue
		}
		n := u16(t+6) / 2
		for s := range n {
			end, start := u16(t+14+2*s), u16(t+16+2*n+2*s)
			delta, offset := u16(t+16+4*n+2*s), u16(t+16+6*n+2*s)
			for c := start; c <= end && c != 0xffff; c++ {
				glyph := c + delta
				if offset != 0 {
					if glyph = u16(t + 16 + 6*n + 2*s + offset + 2*(c-start)); glyph != 0 {
						glyph += delta
					}
				}
				if glyph&0xffff != 0 {
					out[rune(c)] = true
				}
			}
		}
	}
	return out
}

// printable writes characters that the font does not have as \u4e2d, so that a
// name is never silently wrong.
func printable(s string) string {
	var b strings.Builder
	for _, r := range Visible(s) {
		if r == '\n' || has()[r] {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}
