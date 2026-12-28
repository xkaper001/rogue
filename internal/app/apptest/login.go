package apptest

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/hosts"
)

// Login is how a made-up ssh or sudo lets somebody in. Without a password it
// asks nothing.
type Login struct {
	Password string
	Prompt   string // what it says when it asks
	Terminal string // why it asks only in the terminal, if it does
	Notice   string // what it says first, without a question

	mu     sync.Mutex
	hangUp context.CancelCauseFunc
	asked  []askpass.Question
	typed  int // how often it asked in the terminal
}

// Asked lists the questions that went to Rogue's own box.
func (l *Login) Asked() []askpass.Question {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]askpass.Question(nil), l.asked...)
}

// Typed counts how often it had the terminal.
func (l *Login) Typed() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.typed
}

// HangUp ends the connection while a question is open.
func (l *Login) HangUp() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hangUp(errors.New("the connection broke"))
}

// let plays one run. Refused is the answer if nobody may be asked.
func (l *Login) let(ctx context.Context, t *hosts.Terminal, q askpass.Question, refused error) error {
	if l.Password == "" {
		return nil
	}
	if t == nil {
		return refused
	}
	if t.Ask == nil {
		l.mu.Lock()
		l.typed++
		l.mu.Unlock()
		return nil
	}
	if l.Terminal != "" {
		return &askpass.TerminalError{Why: l.Terminal}
	}
	run, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	l.mu.Lock()
	l.hangUp = stop
	l.mu.Unlock()
	ask := func(q askpass.Question) (askpass.Secret, error) {
		l.mu.Lock()
		l.asked = append(l.asked, q)
		l.mu.Unlock()
		s, err := t.Ask(run, q)
		if err != nil && run.Err() != nil {
			err = context.Cause(run)
		}
		return s, err
	}
	if l.Notice != "" {
		q := q
		q.Said, q.Notice = l.Notice, true
		touched, over := context.WithTimeout(run, time.Second) // the operator does what it says
		_, err := t.Ask(touched, q)
		over()
		if run.Err() != nil || err == nil {
			return errors.Join(errors.New("nobody can answer a notice"), context.Cause(run))
		}
	}
	q.Said = l.Prompt
	for range 3 {
		s, err := ask(q)
		if err != nil {
			return err
		}
		if string(s) == l.Password {
			return nil
		}
		q.Again = true
	}
	return refused
}
