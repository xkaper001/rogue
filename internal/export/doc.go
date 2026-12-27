// Package export writes what leaves a workspace: the report, the findings, the
// evidence, and all of it in one file. It never reads the case, and it does not
// know what is secret: whoever calls it hides that first.
package export

import "strings"

// Kind says how a block looks.
type Kind int

// The kinds of block.
const (
	Title Kind = iota
	Heading
	Smaller // a heading below a heading
	Text
	List    // Rows holds one cell each
	Table   // Head and Rows
	Facts   // Rows holds a name and a value each
	Warning // must not be missed
)

// Block is one piece of a report.
type Block struct {
	Kind Kind
	Text string
	Head []string
	Rows [][]string
}

// Doc is a report that has no format yet.
type Doc []Block

// Prose turns what a person wrote into blocks. An empty line starts a new
// paragraph, and lines that begin with "- " are a list. Nothing else means
// anything, so text that came from a target cannot change the report.
func Prose(text string) Doc {
	var out Doc
	var lines []string
	list := false
	end := func() {
		if len(lines) == 0 {
			return
		}
		if list {
			b := Block{Kind: List}
			for _, l := range lines {
				b.Rows = append(b.Rows, []string{l})
			}
			out = append(out, b)
		} else {
			out = append(out, Block{Kind: Text, Text: strings.Join(lines, "\n")})
		}
		lines, list = nil, false
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\t", " "))
		item, isItem := strings.CutPrefix(line, "- ")
		switch {
		case line == "":
			end()
		case isItem:
			if !list {
				end()
			}
			list = true
			lines = append(lines, strings.TrimSpace(item))
		case list: // it goes on
			lines[len(lines)-1] += " " + line
		default:
			lines = append(lines, line)
		}
	}
	end()
	return out
}
