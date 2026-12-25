package ui

import "strings"

// These are copied from docs/07-interface.md, and a test compares them. Never
// change them by hand.
const (
	emblem = `      ⢀⡠⠤⢾⡷⠤⢄⡀      
    ⢀⡔⠉ ⣠⣤⣤⣄ ⠉⢢⡀    
    ⡎ ⢀⣾⠿⢿⡿⠿⣷⡀ ⢱    
━━ ⢾⡷⠶⠘⣇⡀⣸⣇⢀⣸⠃⠶⢾⡷ ━━
    ⢇  ⠈⠻⠷⠾⠟⠁  ⡸    
    ⠈⠣⣀ ⠈⠒⠒⠁ ⣀⠜⠁    
      ⠈⠑⠒⢾⡷⠒⠊⠁      `
	emblemMask = `      rrrrrrrr      
    rrr ssss rrr    
    r ssssssss r    
rr rrrssssssssrrr rr
    r  ssssss  r    
    rrr ssss rrr    
      rrrrrrrr      `
	wordmark = `█▀█ █▀█ █▀▀ █ █ █▀▀
█▀▄ █▄█ █▄█ █▄█ ██▄`
)

// brand draws the emblem and the wordmark, each line as wide as the widest.
// Beside each other they need 7 rows, and the wordmark alone needs 2.
func (l look) brand(withEmblem bool) []string {
	word := strings.Split(wordmark, "\n")
	if !withEmblem {
		return []string{l.ring.Render(word[0]), l.ring.Render(word[1])}
	}
	mask := strings.Split(emblemMask, "\n")
	var out []string
	for y, row := range strings.Split(emblem, "\n") {
		var b strings.Builder
		for x, r := range []rune(row) {
			st := l.ring
			if m := []rune(mask[y]); x < len(m) && m[x] == 's' {
				st = l.skull
			}
			b.WriteString(st.Render(string(r)))
		}
		b.WriteString("     ")
		switch y {
		case 3, 4:
			b.WriteString(l.ring.Render(word[y-3]))
		default:
			b.WriteString(strings.Repeat(" ", len([]rune(word[0]))))
		}
		out = append(out, b.String())
	}
	return out
}
