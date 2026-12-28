package app_test

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app"
)

func TestDollars(t *testing.T) {
	for in, want := range map[string]float64{"3": 3, "$2.50": 2.5, " 0,15 ": 0.15, "0": 0} {
		if got, err := app.Dollars(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "nan", "NaN", "inf", "-1", "1e9", "cheap"} { // "nan" would switch every limit off
		if got, err := app.Dollars(in); err == nil {
			t.Errorf("%q passed as %v", in, got)
		}
	}
}
