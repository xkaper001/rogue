package app

import (
	"context"
	"errors"
	"sync"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/hosts"
)

// PasswordQuestion is what ssh or sudo wants to know from the operator. All but
// Said is in Rogue's words.
type PasswordQuestion struct {
	askpass.Question
	answer chan askpass.Secret // closed if there is none
	gone   <-chan struct{}
	once   sync.Once
}

// Answer passes on what was typed, and overwrites it once it arrived.
func (q *PasswordQuestion) Answer(typed []byte) {
	q.once.Do(func() { q.answer <- typed; close(q.answer) })
}

// Cancel ends the waiting ssh or sudo.
func (q *PasswordQuestion) Cancel() { q.once.Do(func() { close(q.answer) }) }

// Gone is closed when nobody waits for the answer any more.
func (q *PasswordQuestion) Gone() <-chan struct{} { return q.gone }

// CheckPassword refuses what ssh and sudo would not get as it was typed.
func CheckPassword(typed []byte) error { return askpass.Secret(typed).Check() }

// Asking carries the questions of ssh and sudo to the screens, for one thing the
// operator just did. Nothing else can ask: only work that runs with its context
// knows the way, and Close ends that too.
type Asking struct {
	next chan *PasswordQuestion
	over chan struct{}
	once sync.Once
}

// NewAsking begins. Close it when the work has ended.
func NewAsking() *Asking {
	return &Asking{next: make(chan *PasswordQuestion), over: make(chan struct{})}
}

// Close makes every later question fail.
func (a *Asking) Close() { a.once.Do(func() { close(a.over) }) }

// Next waits for a question. It returns nil when the work has ended.
func (a *Asking) Next() *PasswordQuestion {
	select {
	case q := <-a.next:
		return q
	case <-a.over:
		return nil
	}
}

// In lets the work that runs with this context ask.
func (a *Asking) In(ctx context.Context) context.Context { return askpass.With(ctx, a.ask) }

func (a *Asking) ask(ctx context.Context, q askpass.Question) (askpass.Secret, error) {
	p := &PasswordQuestion{Question: q, answer: make(chan askpass.Secret, 1), gone: ctx.Done()}
	select {
	case a.next <- p:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-a.over:
		return nil, errNobodyAsks
	}
	select {
	case s, ok := <-p.answer:
		if !ok {
			return nil, askpass.ErrCancelled
		}
		return s, nil
	case <-ctx.Done():
		p.forget()
		return nil, ctx.Err()
	}
}

// forget makes sure that an answer nobody takes any more is overwritten.
func (q *PasswordQuestion) forget() {
	q.Cancel()
	for s := range q.answer {
		s.Wipe()
	}
}

var errNobodyAsks = errors.New("a password is needed, and Rogue asks for one only when you start something yourself")

type terminalKey struct{}

// InTerminal says that the terminal is free for ssh and sudo to ask in, after the
// operator said yes to that.
func InTerminal(ctx context.Context) context.Context {
	return context.WithValue(ctx, terminalKey{}, true)
}

func terminalIsFree(ctx context.Context) bool {
	free, _ := ctx.Value(terminalKey{}).(bool)
	return free
}

// mayAsk is where ssh and sudo may ask when they run with this context, or nil.
func mayAsk(ctx context.Context) *hosts.Terminal {
	if terminalIsFree(ctx) {
		return theTerminal()
	}
	if ask := askpass.From(ctx); ask != nil {
		return &hosts.Terminal{Ask: ask}
	}
	return nil
}

// Cancelled reports whether the operator closed the question.
func Cancelled(err error) bool { return errors.Is(err, askpass.ErrCancelled) }

// NeedsTerminal says why something can go on only in the terminal, or nothing.
func NeedsTerminal(err error) string {
	var only *askpass.TerminalError
	if errors.As(err, &only) {
		return only.Why
	}
	return ""
}
