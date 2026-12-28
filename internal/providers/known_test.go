package providers

import (
	"strings"
	"testing"
)

// A key goes to these addresses.
func TestKnownServices(t *testing.T) {
	seen := map[string]bool{}
	for _, list := range [][]Service{Online, Here} {
		for _, s := range list {
			if got, err := CleanAddress(s.Address); err != nil || got != s.Address {
				t.Errorf("%s: %q %v", s.Name, got, err)
			}
			if seen[s.Name] || seen[s.Address] || s.Name == "" {
				t.Errorf("%s is there twice", s.Name)
			}
			seen[s.Name], seen[s.Address] = true, true
		}
	}
	if _, err := CleanAddress(Here[0].Address + Here[0].Address); err == nil {
		t.Error("two addresses passed as one")
	}
	for _, s := range Online {
		if !strings.HasPrefix(s.Address, "https://") {
			t.Errorf("%s would be read on the way", s.Name)
		}
	}
	for _, s := range Here {
		if !(Provider{Address: s.Address}).Local() {
			t.Errorf("%s is not on this computer", s.Name)
		}
	}
}
