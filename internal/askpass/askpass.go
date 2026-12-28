// Package askpass brings a question of ssh or sudo to Rogue's screens, and the
// answer back. It keeps no answer longer than the program that asked runs.
package askpass

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// Question is what ssh or sudo wants to know. All but Said is in Rogue's words.
type Question struct {
	Program string // ssh or sudo
	Host    string // the tools host this is about, or empty for this computer
	Why     string // what Rogue is doing
	Said    string // its own words, or empty. A hostile machine may have written them
	Again   bool   // it asks a second time
	Notice  bool   // it only says something, and wants no answer
}

// Ask shows a question and waits for the answer. The context ends when nobody
// waits for that any more.
type Ask func(context.Context, Question) (Secret, error)

// ErrCancelled means that the operator closed the question.
var ErrCancelled = errors.New("you closed the question, so nothing was started")

// TerminalError means that something was asked which Rogue cannot show. The
// operator can go on in the terminal, if they want to.
type TerminalError struct{ Why string }

func (e *TerminalError) Error() string { return e.Why }

// Longest is the longest answer in bytes. ssh and sudo cut what is longer than
// 1023, without a word.
const Longest = 1000

// Secret is an answer. It never prints itself.
type Secret []byte

const (
	hidden     = "[hidden]"
	hiddenLine = "[a line that held what you typed]\n"
)

// Format keeps it out of every kind of formatted text.
func (Secret) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, hidden) }

// MarshalText keeps it out of JSON.
func (Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// Wipe overwrites it.
func (s Secret) Wipe() { clear(s) }

// Check refuses what would not arrive as it was typed.
func (s Secret) Check() error {
	if len(s) > Longest {
		return fmt.Errorf("this is longer than ssh and sudo can take, which is %d letters", Longest)
	}
	for _, b := range s {
		if b == '\n' || b == '\r' || b == 0 {
			return errors.New("a password cannot hold a line break")
		}
	}
	return nil
}

type key struct{}

// With lets what runs with this context ask. Only something the operator just
// did gets such a context, so nothing in the background can ask.
func With(ctx context.Context, ask Ask) context.Context { return context.WithValue(ctx, key{}, ask) }

// From is how to ask, or nil if nobody may.
func From(ctx context.Context) Ask {
	ask, _ := ctx.Value(key{}).(Ask)
	return ask
}

// Given holds what was typed for as long as the program that got it runs, so
// that it can be taken out of what the program says.
type Given struct {
	mu   sync.Mutex
	list []Secret
}

// Add takes over a secret.
func (g *Given) Add(s Secret) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.list = append(g.list, s)
}

// Clean takes out every line that holds a secret. Only a part would tell the rest
// where a short one was.
func (g *Given) Clean(text string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var b strings.Builder
	for line := range strings.Lines(text) {
		if slices.ContainsFunc(g.list, func(s Secret) bool { return len(s) > 0 && bytes.Contains([]byte(line), s) }) {
			line = hiddenLine
		}
		b.WriteString(line)
	}
	return b.String()
}

// Wipe overwrites them all.
func (g *Given) Wipe() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.list {
		s.Wipe()
	}
	g.list = nil
}

// Last is the end of what a program said, as one line for an error.
func Last(text string) string {
	var lines []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	const most, longest = 3, 400
	text = strings.Join(lines[max(0, len(lines)-most):], " / ")
	if len(text) > longest {
		text = strings.ToValidUTF8(text[:longest], "") + "…"
	}
	return text
}

// terminalWords are what sudo says when it wants a terminal, or does not know how
// to ask in another way.
var terminalWords = []string{"must have a tty", "a terminal is required", "no tty present", "usage: sudo", "invalid option", "unrecognized option"}

// WantsTerminal reports whether sudo refused to ask outside a terminal.
func WantsTerminal(said string) bool {
	return slices.ContainsFunc(terminalWords, func(w string) bool { return strings.Contains(said, w) })
}
