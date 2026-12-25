// Package redact keeps credentials out of commands, logs and whatever is shown.
package redact

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The same spelling as in package cmdscan.
var placeholder = regexp.MustCompile(`\{\{cred:([a-z0-9][a-z0-9_-]*)\}\}`)

// Placeholder is how a credential is written in a command.
func Placeholder(name string) string { return "{{cred:" + name + "}}" }

// GoodName reports whether a credential may be called this.
func GoodName(name string) bool {
	m := placeholder.FindString(Placeholder(name))
	return m == Placeholder(name) && len(name) <= 64
}

// Fill turns each placeholder in a bash command into a variable, and returns
// the variables to set. The values never appear in the text of the command.
func Fill(command string, values map[string]string) (script string, env map[string]string, err error) {
	if !strings.Contains(command, "{{cred") {
		return command, nil, nil
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return "", nil, err
	}
	env = map[string]string{}
	names := map[string]string{}
	variable := func(name string) string {
		value, ok := values[name]
		if !ok {
			err = errors.Join(err, fmt.Errorf("there is no credential called %q", name))
		}
		if names[name] == "" {
			names[name] = fmt.Sprintf("ROGUE_CRED_%d", len(names)+1)
			env[names[name]] = value
		}
		return "${" + names[name] + "}"
	}
	type edit struct {
		from, to int
		text     string
	}
	var edits []edit
	replace := func(n syntax.Node, before, after string) {
		from, to := int(n.Pos().Offset()), int(n.End().Offset())
		for _, m := range placeholder.FindAllStringSubmatchIndex(command[from:to], -1) {
			name := command[from+m[2] : from+m[3]]
			edits = append(edits, edit{from + m[0], from + m[1], before + variable(name) + after})
		}
	}
	quoted := map[syntax.Node]bool{}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.DblQuoted:
			for _, p := range n.Parts {
				quoted[p] = true
			}
		case *syntax.SglQuoted:
			replace(n, `'"`, `"'`)
		case *syntax.Lit:
			if quoted[n] {
				replace(n, "", "")
			} else {
				replace(n, `"`, `"`)
			}
		}
		return true
	})
	if err != nil {
		return "", nil, err
	}
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(b.from, a.from) })
	script = command
	for _, e := range edits {
		script = script[:e.from] + e.text + script[e.to:]
	}
	if strings.Contains(script, "{{cred") {
		return "", nil, errors.New("a credential is in a place where it cannot be filled in")
	}
	return script, env, nil
}

const shortest = 4 // hiding less would ruin ordinary text

// Hider replaces known credentials with their placeholders.
type Hider struct {
	forms   []form // longest first
	longest int
}

type form struct{ text, name string }

// NewHider takes the value of each credential by name.
func NewHider(values map[string]string) *Hider {
	h := &Hider{}
	add := func(text, name string) {
		if f := (form{text, name}); len(text) >= shortest && !slices.Contains(h.forms, f) {
			h.forms = append(h.forms, f)
			h.longest = max(h.longest, len(text))
		}
	}
	for name, v := range values {
		if len(v) < shortest {
			continue
		}
		add(v, name)
		add(url.QueryEscape(v), name)
		add(url.PathEscape(v), name)
		add(strings.ReplaceAll(v, "/", `\/`), name)
		if b, err := json.Marshal(v); err == nil {
			add(string(b[1:len(b)-1]), name)
		}
		// In base64 a value looks different at each of three positions. Only the
		// letters that depend on nothing around the value are certain.
		for shift := range 3 {
			padded := append(make([]byte, shift), v...)
			whole := len(padded) / 3 * 3
			first := (shift*8 + 5) / 6
			for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
				if s := enc.EncodeToString(padded[:whole]); len(s)-first >= 8 {
					add(s[first:], name)
				}
			}
		}
	}
	slices.SortFunc(h.forms, func(a, b form) int {
		return cmp.Or(cmp.Compare(len(b.text), len(a.text)), strings.Compare(a.name, b.name), strings.Compare(a.text, b.text))
	})
	return h
}

// Hide replaces every known credential, and reports whether there was one.
func (h *Hider) Hide(text string) (string, bool) {
	out, _, found := h.hide([]byte(text), true)
	return string(out), found
}

// hide returns the safe text, and what to keep until more arrives.
func (h *Hider) hide(b []byte, last bool) (out, rest []byte, found bool) {
	// The start of a credential may be at the very end, so wait with that part.
	safe := len(b)
	if !last {
		safe = min(len(b), max(0, len(b)-h.longest+1))
	}
	i := 0
next:
	for i < safe {
		for _, f := range h.forms {
			if bytes.HasPrefix(b[i:], []byte(f.text)) {
				out = append(out, Placeholder(f.name)...)
				i += len(f.text)
				found = true
				continue next
			}
		}
		out = append(out, b[i])
		i++
	}
	return out, b[i:], found
}

// Stream hides credentials in text that arrives in pieces. Close it to write
// what it still holds back.
type Stream struct {
	h     *Hider
	w     io.Writer
	rest  []byte
	found bool
}

// Stream returns a writer that passes safe text on to w.
func (h *Hider) Stream(w io.Writer) *Stream { return &Stream{h: h, w: w} }

func (s *Stream) Write(p []byte) (int, error) {
	if err := s.flush(p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close writes what was held back.
func (s *Stream) Close() error { return s.flush(nil, true) }

// Found reports whether a credential was seen.
func (s *Stream) Found() bool { return s.found }

func (s *Stream) flush(p []byte, last bool) error {
	out, rest, found := s.h.hide(append(s.rest, p...), last)
	s.rest, s.found = slices.Clone(rest), s.found || found
	if len(out) == 0 {
		return nil
	}
	_, err := s.w.Write(out)
	return err
}
