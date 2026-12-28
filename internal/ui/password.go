package ui

import (
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// passwordBox is where the operator types what ssh or sudo asks for. The text
// stays in memory: it goes to the program that asked, and is not kept, saved or
// logged. The memory of a text field cannot be wiped with certainty.
type passwordBox struct {
	t      *attempt
	q      *app.PasswordQuestion
	field  *field // nil for a notice
	quiet  time.Time
	err    string
	closed chan struct{}
}

func newPasswordBox(m *Model, t *attempt, q *app.PasswordQuestion) *passwordBox {
	b := &passwordBox{t: t, q: q, quiet: m.opts.Now(), closed: make(chan struct{})}
	if !q.Notice {
		b.field = newField(m.look, "", "").secret()
	}
	return b
}

func (b *passwordBox) typing() bool { return true }
func (b *passwordBox) width() int   { return 72 }

// shut takes the box off the screen and lets go of what was typed.
func (b *passwordBox) shut(m *Model) {
	for i, p := range m.popups {
		if p == popup(b) {
			m.popups = append(m.popups[:i:i], m.popups[i+1:]...)
			break
		}
	}
	if b.field != nil {
		b.field.set("")
	}
	b.t.box = nil
	close(b.closed)
	m.busy = b.t.doing
}

// early reports whether a key was meant for what was there before the box. Each
// one starts the pause again, so that no half of a word lands here.
func (b *passwordBox) early(m *Model) bool {
	if tooEarly(m, b.quiet) {
		b.quiet = m.opts.Now()
		return true
	}
	return false
}

func (b *passwordBox) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if b.early(m) {
		return nil
	}
	switch k.String() {
	case "esc":
		if b.field == nil {
			b.t.stop(m)
			return nil
		}
		b.q.Cancel()
		b.shut(m)
		m.busy = "Stopping…"
		return b.t.listen()
	case "enter":
		return b.send(m)
	}
	if b.field != nil {
		b.err = ""
		b.field.key(k)
	}
	return nil
}

func (b *passwordBox) paste(m *Model, s string) tea.Cmd {
	if b.early(m) || b.field == nil {
		return nil
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r") // copied with its line
	if err := app.CheckPassword([]byte(s)); err != nil {
		b.err = sentence(err.Error()) + ". Nothing was pasted."
		return nil
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		b.err = "That holds a character that is not text. Nothing was pasted."
		return nil
	}
	b.err = ""
	b.field.paste(s)
	return nil
}

// send passes on what was typed. An empty answer is held back, because it would
// count as a wrong password.
func (b *passwordBox) send(m *Model) tea.Cmd {
	if b.field == nil {
		return nil
	}
	typed := []byte(b.field.raw())
	if len(typed) == 0 {
		b.err = "Type it first, or press esc to stop."
		return nil
	}
	if err := app.CheckPassword(typed); err != nil {
		b.err = sentence(err.Error()) + "."
		return nil
	}
	b.q.Answer(typed)
	b.shut(m)
	return b.t.listen()
}

// The most that a program or another machine may put in the box.
const (
	mostSaid  = 200 // letters
	saidLines = 3
)

// draw shows fewer of the program's words where the window is low, so that the
// field and the keys always fit.
func (b *passwordBox) draw(m *Model, w int) []string {
	rows := b.rows(m, w, saidLines)
	for n := saidLines - 1; n > 0 && len(rows) > m.h-4; n-- {
		rows = b.rows(m, w, n)
	}
	return rows
}

func (b *passwordBox) rows(m *Model, w, lines int) []string {
	l, q := m.look, b.q
	title := q.Program + " needs your password"
	if q.Program == "ssh" {
		title += " or passphrase"
	}
	if q.Notice {
		title = q.Program + " waits for you"
	}
	rows := wrap(title, w, l.bold)
	where := "on this computer"
	if q.Host != "" && q.Program == "sudo" {
		where = "on the tools host " + q.Host
	}
	rows = append(rows, l.fact(w, "Asked by", span{q.Program + ", " + where, l.plain}))
	if q.Host != "" && q.Program != "sudo" {
		rows = append(rows, l.fact(w, "For", span{"the tools host " + q.Host, l.plain}))
	}
	rows = append(rows, l.fact(w, "Why", span{q.Why, l.plain}))
	if q.Said != "" {
		rows = append(rows, wrap("What it said. These are not Rogue’s words:", w, l.dim)...)
		rows = append(rows, said(l, q.Said, w, lines)...)
	}
	right := []hint{{"esc", "stop"}}
	if b.field == nil {
		return append(rows, "", l.hints(w, nil, right))
	}
	rows = append(rows, b.field.box(l, w, true)...)
	switch {
	case b.err != "":
		rows = append(rows, wrap(b.err, w, l.danger)...)
	case q.Again:
		rows = append(rows, wrap("That was not accepted, or it wants one more thing, such as a code.", w, l.attention)...)
	default:
		rows = append(rows, wrap("Rogue passes it to "+q.Program+" and does not keep it.", w, l.dim)...)
	}
	return append(rows, "", l.hints(w, []hint{{"enter", "send"}}, right))
}

// said draws text of a program or of another machine, each line with a bar in
// front, so that it cannot pass for Rogue's own.
func said(l look, text string, w, lines int) (out []string) {
	text = codes(strings.TrimSpace(text))
	short := cut(text, mostSaid, "…")
	rows := wrap(short, w-2, l.plain)
	if len(rows) > lines {
		rows = append(rows[:lines-1], cut(rows[lines-1], w-3, "")+l.dim.Render("…"))
	}
	for _, r := range rows {
		out = append(out, l.attention.Render("┃ ")+r)
	}
	return out
}
