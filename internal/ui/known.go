package ui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// known are ready answers below a line of text. The arrows put one into the
// field, where it can still be changed, and typing leaves only those that fit.
type known struct {
	all    []option
	filter string // what was typed. An answer that was put into the field does not count
	top    int
}

// withKnown gives the field ready answers.
func (f *field) withKnown(all []option) *field {
	if len(all) > 0 {
		f.known = &known{all: all}
	}
	return f
}

// fit returns the answers that have every typed word in them.
func (k *known) fit() (out []option) {
	words := strings.Fields(strings.ToLower(k.filter))
	for _, o := range k.all {
		in := strings.ToLower(o.label + " " + o.value)
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(in, w) }) {
			out = append(out, o)
		}
	}
	return out
}

func at(list []option, value string) int {
	return slices.IndexFunc(list, func(o option) bool { return o.value == value })
}

// knownKey reports whether the key was for the ready answers. Enter is, as long
// as only a name was typed: "groq" is not an address, and a key must not go to
// a computer of that name.
func (f *field) knownKey(k tea.KeyPressMsg) bool {
	if f.known == nil {
		return false
	}
	list := f.known.fit()
	i := at(list, f.value())
	switch key := k.String(); key {
	case "down":
		i = min(i+1, len(list)-1)
	case "up":
		i = max(i-1, 0)
	case "tab":
		i = max(i, 0)
	case "enter":
		if f.value() == "" || strings.ContainsAny(f.value(), ".:/") || len(list) == 0 {
			return false
		}
		i = 0
	default:
		return false
	}
	if len(list) > 0 {
		f.set(list[i].value)
	}
	return true
}

// pasteKnown makes room for an address that is pasted over a ready one.
func (f *field) pasteKnown(s string) {
	if f.known != nil && strings.Contains(s, "://") && at(f.known.all, f.value()) >= 0 {
		f.set("")
	}
}

// typedKnown looks again after the text changed.
func (f *field) typedKnown() {
	if f.known != nil {
		f.known.filter, f.known.top = f.value(), 0
	}
}

// drawKnown draws the ready answers in at most h lines, and always as many, so
// that nothing jumps while typing.
func (f *field) drawKnown(l look, w, h int) []string {
	if f.known == nil {
		return nil
	}
	k := f.known
	h = max(0, min(h, len(k.all)))
	list := k.fit()
	chosen := at(list, f.value())
	k.top = window(k.top, max(0, chosen), len(list), h)
	var out []string
	for i := k.top; i < min(len(list), k.top+h); i++ {
		o := list[i]
		out = append(out, l.row(w, i == chosen, []span{{o.label, l.plain}}, []span{{o.value, l.dim}}))
	}
	return block(out, w, h)
}
