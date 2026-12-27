package burp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/burp/burptest"
)

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

var ctx = context.Background()

func take(t *testing.T, dir string) *Hold {
	t.Helper()
	h, err := Take(dir, 9876, "the workspace acme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func TestPointAndRestore(t *testing.T) {
	dir := t.TempDir()
	b, h := burptest.New(), take(t, dir)
	before := b.Text("user_options") + b.Text("project_options")
	if unread, err := h.Point(ctx, b, way); err != nil || unread {
		t.Fatal(unread, err)
	}
	if !strings.Contains(b.Text("user_options"), way.Password) || !strings.Contains(b.Text("project_options"), way.Password) || strings.Contains(b.Text("project_options"), "10.0.0.9") {
		t.Errorf("%s\n%s", b.Text("user_options"), b.Text("project_options"))
	}
	if !strings.Contains(b.Text("project_options"), "8080") || !strings.Contains(b.Text("user_options"), "font_size") {
		t.Error("other settings were touched")
	}
	file, err := os.ReadFile(filepath.Join(dir, "burp-9876.json"))
	if err != nil || strings.Contains(string(file), way.Password) {
		t.Fatalf("%s %v", file, err)
	}
	// Rogue crashes, and the next one uses another port. The old settings stay.
	_ = h.Close()
	if left, err := Changed(dir, 9876); err != nil || !left {
		t.Fatal(left, err)
	}
	h = take(t, dir)
	next := way
	next.Port, next.User = 50000, "rogue-next"
	if _, err := h.Point(ctx, b, next); err != nil {
		t.Fatal(err)
	}
	if r, err := h.Restore(ctx, b); err != nil || r.Lost || r.Kept != nil {
		t.Fatal(r, err)
	}
	if after := b.Text("user_options") + b.Text("project_options"); after != before {
		t.Errorf("before %s\nafter  %s", before, after)
	}
	if left, err := Changed(dir, 9876); err != nil || left {
		t.Error("the old settings are still kept", err)
	}
}

func TestBurpThatDoesNotFollow(t *testing.T) {
	b, h := burptest.New(), take(t, t.TempDir())
	b.Locked = true
	if _, err := h.Point(ctx, b, way); !errors.Is(err, errEditing) {
		t.Errorf("%v", err)
	}
	b.Locked, b.Eats = false, true
	if _, err := h.Point(ctx, b, way); !errors.Is(err, errEditing) {
		t.Errorf("a project that overrides is not noticed: %v", err)
	}
	b.Eats, b.Hides = false, true
	if unread, err := h.Point(ctx, b, way); err != nil || !unread {
		t.Errorf("%v, %v", unread, err)
	}
	before := burptest.New().Text("user_options")
	b.Hides = false
	if r, err := h.Restore(ctx, b); err != nil || r.Lost || b.Text("user_options") != before {
		t.Errorf("%+v, %v", r, err)
	}
	b = burptest.New() // hides from the start, and has a password that nobody can keep
	b.Hides = true
	b.Change(string(User), socks, "username", "me")
	b.Change(string(User), socks, "password", "old"+"-word")
	if _, err := h.Point(ctx, b, way); err != nil {
		t.Fatal(err)
	}
	if r, err := h.Restore(ctx, b); err != nil || !r.Lost || strings.Contains(b.Text("user_options"), "****") || !strings.Contains(b.Text("user_options"), `"username":"me"`) {
		t.Errorf("%+v, %v: %s", r, err, b.Text("user_options"))
	}
	b = burptest.New()
	b.Change(string(Project), socks, "a_new_proxy_field", "x")
	if _, err := h.Point(ctx, b, way); err == nil || b.Changes() > 0 {
		t.Errorf("it changed settings before it understood all of them: %v, %d", err, b.Changes())
	}
}

func TestOldPasswordsAreInTheKeychainOnly(t *testing.T) {
	dir := t.TempDir()
	b, h := burptest.New(), take(t, dir)
	word := "old" + "-word"
	b.Change(string(User), socks, "password", word)
	b.Change(string(User), upstream, "servers", []any{map[string]any{"proxy_host": strings.Repeat("a", 5000) + ".test", "password": word}})
	before := b.Text("user_options")
	if _, err := h.Point(ctx, b, way); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Point(ctx, b, way); err != nil { // again, as after a reconnect
		t.Fatal(err)
	}
	if file, err := os.ReadFile(h.file); err != nil || strings.Contains(string(file), word) || strings.Contains(string(file), "aaaa") {
		t.Fatalf("%s %v", file, err)
	}
	if _, err := h.Restore(ctx, b); err != nil {
		t.Fatal(err)
	}
	if b.Text("user_options") != before {
		t.Error("the old settings did not come back")
	}
	if _, err := h.secret(User); err == nil {
		t.Error("they are still in the keychain")
	}
}

func TestRestoringLeavesWhatTheOperatorChanged(t *testing.T) {
	b, h := burptest.New(), take(t, t.TempDir())
	if _, err := h.Point(ctx, b, way); err != nil {
		t.Fatal(err)
	}
	b.Change(string(Project), socks, "host", "192.0.2.1")
	if r, err := h.Restore(ctx, b); err != nil || len(r.Kept) != 1 || r.Kept[0] != Project || !strings.Contains(b.Text("project_options"), "192.0.2.1") {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestOneAtATime(t *testing.T) {
	dir := t.TempDir()
	h := take(t, dir)
	var used *UsedError
	if _, err := Take(dir, 9876, "other"); !errors.As(err, &used) || used.By != "the workspace acme" {
		t.Errorf("%v", err)
	}
	if other, err := Take(dir, 9877, "other"); err != nil {
		t.Error(err)
	} else {
		_ = other.Close()
	}
	_ = h.Close()
	_ = take(t, dir).Close()
}
