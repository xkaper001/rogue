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
