package ui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
)

// field is one line of input in a box. The input of huh takes the keys. It gets
// no key map, so that enter, tab and esc mean what the screen around it says.
type field struct {
	in     *huh.Input
	hidden bool      // it is drawn as dots
	fresh  bool      // the text was replaced and has not been drawn yet
	paths  *pathHelp // set if it takes a path
	known  *known    // set if there are ready answers
}

func newField(l look, value, placeholder string) *field {
	in := huh.NewInput().Prompt("").Placeholder(placeholder).CharLimit(4000)
	in.WithTheme(huh.ThemeFunc(func(bool) *huh.Styles {
		text := huh.TextInputStyles{Text: l.plain, Placeholder: l.dim, Cursor: lipgloss.NewStyle().Foreground(lipgloss.Color("7"))}
		field := huh.FieldStyles{Base: lipgloss.NewStyle().Inline(true), TextInput: text} // a long placeholder is cut, not wrapped
		return &huh.Styles{Focused: field, Blurred: field}
	}))
	f := &field{in: in}
	f.set(value)
	in.Focus() // the cursor does not blink, so its command is left out
	return f
}

// secret shows dots in place of what is typed.
func (f *field) secret() *field {
	f.in.EchoMode(huh.EchoModePassword)
	f.hidden = true
	return f
}

func (f *field) value() string {
	if f.hidden {
		return f.raw() // a password may begin or end with a space
	}
	return strings.TrimSpace(f.raw())
}

// raw is the text with the spaces around it.
func (f *field) raw() string { s, _ := f.in.GetValue().(string); return s }

// set replaces the text, with the cursor at its end.
func (f *field) set(s string) {
	empty := ""
	f.in.Value(&empty)
	f.in.Value(&s)
	f.fresh = true
}

func (f *field) key(k tea.KeyPressMsg) { f.in.Update(k) }

func (f *field) paste(s string) { f.in.Update(tea.PasteMsg{Content: s}) }

// box draws the input with a border, 3 lines high.
func (f *field) box(l look, w int, focused bool) []string {
	c := color.Color(lipgloss.Color("#71717a"))
	if focused {
		c = lipgloss.Color(l.Bright)
		f.in.Focus()
	} else {
		f.in.Blur()
	}
	return framed(f.line(w-4), c)
}

// framed draws one line in a box.
func framed(line string, c color.Color) []string {
	return strings.Split(lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(c).Render(" "+line+" "), "\n")
}

// line draws only the text.
func (f *field) line(w int) string {
	f.in.WithWidth(w) // with a cell for the cursor after the last letter
	if f.fresh {
		// The input scrolls to its cursor only when that moves, and it was put at
		// the end before the width was known.
		f.fresh = false
		f.key(tea.KeyPressMsg{Code: tea.KeyEnd})
	}
	view := f.in.View()
	if f.hidden && f.raw() != "" { // huh has only stars
		view = strings.ReplaceAll(view, "*", "•")
	}
	return block([]string{view}, w, 1)[0]
}

// framedArea draws a field of many lines in a box, h lines high.
func framedArea(a *textarea.Model, l look, w, h int) []string {
	a.SetWidth(w - 4)
	a.SetHeight(h - 2)
	rows := block(strings.Split(a.View(), "\n"), w-4, h-2)
	return strings.Split(lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(l.Bright)).Render(strings.Join(inset(rows, 1), "\n")), "\n")
}
