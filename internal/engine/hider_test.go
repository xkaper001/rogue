package engine

import (
	"errors"
	"testing"

	"github.com/zalando/go-keyring"
)

// Text for the AI must wait if a credential cannot be read, because then nobody
// knows what to hide.
func TestHider(t *testing.T) {
	w := newWorld(t, "10.0.0.0/24")
	if err := w.AddKeychainCredential(ctx, "lab", "made-up-secret"); err != nil {
		t.Fatal(err)
	}
	h, err := w.Hider(ctx, map[string]string{"ai": "another-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := h.Hide("made-up-secret and another-secret"); got != "{{cred:lab}} and {{cred:ai}}" {
		t.Error(got)
	}
	defer keyring.MockInit()
	keyring.MockInitWithError(errors.New("locked"))
	if _, err := w.Hider(ctx, nil); err == nil {
		t.Error("a locked keychain was ignored")
	}
}
