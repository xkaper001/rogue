package providers

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Spending is what the agent used this month, in every workspace.
type Spending struct {
	Month   string  `json:"month"` // such as 2026-12
	Dollars float64 `json:"dollars"`
	Tokens  int64   `json:"tokens"`
}

// Ledger keeps the total in a file that every open copy of Rogue shares.
type Ledger struct {
	File string
	Now  func() time.Time
	mu   sync.Mutex
}

// Spent reads the total of this month.
func (l *Ledger) Spent() (Spending, error) { return l.change(0, 0) }

// Add counts one call, and returns the new total.
func (l *Ledger) Add(dollars float64, tokens int64) (Spending, error) {
	return l.change(dollars, tokens)
}

func (l *Ledger) change(dollars float64, tokens int64) (s Spending, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.File), 0o700); err != nil {
		return s, err
	}
	// The lock is on a second file, because the first one is replaced.
	lock, err := os.OpenFile(l.File+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return s, err
	}
	defer lock.Close() // this also drops the lock
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return s, err
	}
	b, err := os.ReadFile(l.File)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &s); err != nil {
			return s, errors.New("the file with this month's AI spending cannot be read: " + l.File)
		}
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	if month := now().Format("2006-01"); s.Month != month {
		s = Spending{Month: month}
	}
	if dollars == 0 && tokens == 0 {
		return s, nil
	}
	s.Dollars, s.Tokens = s.Dollars+dollars, s.Tokens+tokens
	if b, err = json.Marshal(s); err != nil {
		return s, err
	}
	next := l.File + ".new"
	if err := os.WriteFile(next, append(b, '\n'), 0o600); err != nil {
		return s, err
	}
	return s, os.Rename(next, l.File)
}
