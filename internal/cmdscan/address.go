package cmdscan

import (
	"errors"

	"github.com/xkaper001/rogue/internal/scope"
)

// WebAddress reads one web address as strictly as a command is read.
func WebAddress(text string) (scope.Target, Effect, error) {
	s := &scanner{leftOut: map[string]bool{}}
	t, ok := s.web(text)
	if !ok || s.Verdict != scope.InScope {
		why := "this is not a web address"
		if len(s.Reasons) > 0 {
			why = s.Reasons[0]
		}
		return scope.Target{}, 0, errors.New(why)
	}
	return t, s.Effects, nil
}

// Method says what a request with this method does.
func Method(m string) Effect {
	s := &scanner{}
	s.method(m)
	return s.Effects
}

// Excluded reports whether a text names something excluded, in any spelling. It
// is for what no scanner can read, so it finds too much rather than too little.
func Excluded(text string, sc scope.Context) (why string, bad bool) {
	s := &scanner{Env: Env{Scope: sc}, leftOut: map[string]bool{}}
	s.Verdict = scope.Unclear
	s.sweep(text)
	if s.Verdict == scope.Refused {
		return s.Reasons[0], true
	}
	if at := sc.Finder().Find(text); len(at) > 0 {
		return text[at[0][0]:at[0][1]] + " is excluded", true
	}
	return "", false
}
