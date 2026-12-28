package ui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestPasswordsAreDots(t *testing.T) {
	f := newField(rose, "", "").secret()
	for _, r := range " p*ss " {
		f.key(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	if got := unstyled(f.line(20)); !strings.HasPrefix(got, "•••••• ") || strings.ContainsAny(got, "ps*") {
		t.Errorf("%q", got)
	}
	if f.value() != " p*ss " {
		t.Errorf("%q", f.value())
	}
	open := newField(rose, "*.example.test", "")
	if got := unstyled(open.line(20)); !strings.HasPrefix(got, "*.example.test") {
		t.Errorf("%q", got)
	}
}

// What enter, tab and esc do is decided around the field, never by huh.
func TestAFieldOnlyTakesText(t *testing.T) {
	f := newField(rose, "abc", "")
	for _, k := range []string{"enter", "tab", "shift+tab", "esc", "up", "down"} {
		f.key(named[k])
	}
	f.key(tea.KeyPressMsg{Code: 'd', Text: "d"})
	f.paste("e\nf\x1b[31mg")
	if got := f.value(); !strings.HasPrefix(got, "abcde f") || strings.ContainsAny(got, "\n\x1b") {
		t.Errorf("%q", got)
	}
	f.set("other")
	f.key(tea.KeyPressMsg{Code: '!', Text: "!"})
	if got := f.value(); got != "other!" {
		t.Errorf("the cursor is not at the end: %q", got)
	}
}

func TestALongPlaceholderStaysOnOneLine(t *testing.T) {
	f := newField(rose, "", strings.Repeat("a long example ", 10))
	if rows := f.box(rose, 40, true); len(rows) != 3 || cellWidth(unstyled(rows[1])) != 40 {
		t.Errorf("%q", rows)
	}
}

// A path that is already there is as long as the folder it is in.
func TestALongValueShowsItsEnd(t *testing.T) {
	long := "/a/" + strings.Repeat("long-folder/", 10) + "lab.ovpn"
	f := newField(rose, long, "")
	if got := unstyled(f.line(30)); !strings.Contains(got, "lab.ovpn") {
		t.Errorf("%q", got)
	}
	f.set("/b" + long)
	if got := unstyled(f.line(30)); !strings.Contains(got, "lab.ovpn") {
		t.Errorf("after set: %q", got)
	}
}
