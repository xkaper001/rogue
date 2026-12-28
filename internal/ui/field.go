package ui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/textarea"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// field is one line of input in a box.
type field struct {
	in    textinput.Model
	paths *pathHelp // set if it takes a path
}

func newField(l look, value, placeholder string) *field {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = placeholder
	in.CharLimit = 4000
	st := in.Styles()
	st.Focused.Text, st.Focused.Placeholder = l.plain, l.dim
	st.Cursor.Blink = false
	in.SetStyles(st)
	in.SetValue(value)
	in.CursorEnd()
	in.Focus()
	return &field{in: in}
}

// secret shows dots in place of what is typed.
func (f *field) secret() *field {
	f.in.EchoMode = textinput.EchoPassword
	f.in.EchoCharacter = '•'
	return f
}

func (f *field) value() string {
	if f.in.EchoMode == textinput.EchoPassword {
		return f.in.Value() // a password may begin or end with a space
	}
	return strings.TrimSpace(f.in.Value())
}

// raw is the text with the spaces around it.
func (f *field) raw() string { return f.in.Value() }

func (f *field) set(s string) {
	f.in.SetValue(s)
	f.in.CursorEnd()
}

func (f *field) key(k tea.KeyPressMsg) {
	f.in, _ = f.in.Update(k)
}

func (f *field) paste(s string) {
	f.in, _ = f.in.Update(tea.PasteMsg{Content: s})
}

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
	f.in.SetWidth(w - 1) // the cursor needs a cell after the last letter
	return block([]string{f.in.View()}, w, 1)[0]
}

// framedArea draws a field of many lines in a box, h lines high.
func framedArea(a *textarea.Model, l look, w, h int) []string {
	a.SetWidth(w - 4)
	a.SetHeight(h - 2)
	rows := block(strings.Split(a.View(), "\n"), w-4, h-2)
	return strings.Split(lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(l.Bright)).Render(strings.Join(inset(rows, 1), "\n")), "\n")
}
