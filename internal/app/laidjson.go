package app

import (
	"encoding/json"
	"strings"
)

// json lays out one document, or one on each line. It copies every name and value
// as it is written, so names that come twice, their order and long numbers stay.
func (p *page) json(body string) {
	if json.Valid([]byte(body)) {
		p.document(body)
		return
	}
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line[0] != '{' && line[0] != '[' || !json.Valid([]byte(line)) {
			p.bad = true
		}
		if p.bad {
			return
		}
		p.document(line)
	}
}

// document lays out text that is valid JSON.
func (p *page) document(s string) {
	name := false // the next string is the name of a field
	var in []byte // the brackets that are open
	for i := 0; i < len(s) && !p.bad; {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n':
			i++
		case '{', '[':
			p.add(SignPart, s[i:i+1])
			i++
			if rest := strings.TrimLeft(s[i:], " \t\r\n"); rest[0] == '}' || rest[0] == ']' {
				i = len(s) - len(rest) + 1
				p.add(SignPart, rest[:1])
				continue
			}
			p.end()
			in, name = append(in, c), c == '{'
			p.depth++
		case '}', ']':
			p.end()
			p.depth--
			in, name = in[:len(in)-1], false
			p.add(SignPart, s[i:i+1])
			i++
		case ',':
			p.add(SignPart, ",")
			p.end()
			name = in[len(in)-1] == '{'
			i++
		case ':':
			p.add(SignPart, ": ")
			name = false
			i++
		default:
			n := scalar(s[i:])
			kind := ValuePart
			if name {
				kind = NamePart
			}
			p.add(kind, s[i:i+n])
			i += n
		}
	}
	p.end()
}

// scalar is how long the string, number or word at the start of s is.
func scalar(s string) int {
	if s[0] != '"' {
		if n := strings.IndexAny(s, ",]} \t\r\n"); n >= 0 {
			return n
		}
		return len(s)
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(s)
}
