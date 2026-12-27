package burp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/xkaper001/rogue/internal/mcp"
)

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

var ctx = context.Background()

// made is a made-up Burp that merges settings as the real one does.
type made struct {
	level  map[Level]map[string]any
	locked bool // changing settings is off
	hides  bool // passwords
	eats   bool // takes the user's settings and not the project's
	sets   int
}

func newBurp(t *testing.T) *made {
	t.Helper()
	b := &made{level: map[Level]map[string]any{}}
	for l, text := range map[Level]string{User: userOptions, Project: projectOptions} {
		var v map[string]any
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			t.Fatal(err)
		}
		b.level[l] = v
	}
	return b
}

func merge(into, from map[string]any) {
	for k, v := range from {
		if m, ok := v.(map[string]any); ok {
			if old, ok := into[k].(map[string]any); ok {
				merge(old, m)
				continue
			}
		}
		into[k] = v
	}
}

func (b *made) Call(_ context.Context, tool string, in json.RawMessage) (mcp.Result, error) {
	for _, l := range Levels {
		read, change := l.Tools()
		switch tool {
		case read:
			text, _ := json.Marshal(b.level[l])
			if b.hides {
				text = []byte(strings.ReplaceAll(string(text), way.Password, "***[ENCRYPTED]***x"))
			}
			return mcp.Result{Text: string(text)}, nil
		case change:
			b.sets++
			if b.locked {
				return mcp.Result{Text: "User has disabled configuration editing."}, nil
			}
			if b.eats && l == Project {
				return mcp.Result{Text: "Project configuration has been applied"}, nil
			}
			var x struct{ JSON string }
			var v map[string]any
			if json.Unmarshal(in, &x) != nil || json.Unmarshal([]byte(x.JSON), &v) != nil {
				return mcp.Result{Failed: true}, nil
			}
			merge(b.level[l], v)
			return mcp.Result{Text: "configuration has been applied"}, nil
		}
	}
	return mcp.Result{}, errors.New("no such tool")
}

func (b *made) text(l Level) string { t, _ := json.Marshal(b.level[l]); return string(t) }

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
	b, h := newBurp(t), take(t, dir)
	before := b.text(User) + b.text(Project)
	if unread, err := h.Point(ctx, b, way); err != nil || unread {
		t.Fatal(unread, err)
	}
	if !strings.Contains(b.text(User), way.Password) || !strings.Contains(b.text(Project), way.Password) || strings.Contains(b.text(Project), "10.0.0.9") {
		t.Errorf("%s\n%s", b.text(User), b.text(Project))
	}
	if !strings.Contains(b.text(Project), "8080") || !strings.Contains(b.text(User), "font_size") {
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
	if after := b.text(User) + b.text(Project); after != before {
		t.Errorf("before %s\nafter  %s", before, after)
	}
	if left, err := Changed(dir, 9876); err != nil || left {
		t.Error("the old settings are still kept", err)
	}
}

func TestBurpThatDoesNotFollow(t *testing.T) {
	b, h := newBurp(t), take(t, t.TempDir())
	b.locked = true
	if _, err := h.Point(ctx, b, way); !errors.Is(err, errEditing) {
		t.Errorf("%v", err)
	}
	b.locked, b.eats = false, true
	if _, err := h.Point(ctx, b, way); !errors.Is(err, errEditing) {
		t.Errorf("a project that overrides is not noticed: %v", err)
	}
	b.eats, b.hides = false, true
	if unread, err := h.Point(ctx, b, way); err != nil || !unread {
		t.Errorf("%v, %v", unread, err)
	}
	b = newBurp(t)
	delete(b.level[Project], "project_options")
	if _, err := h.Point(ctx, b, way); err == nil || b.sets > 0 {
		t.Errorf("it changed settings before it understood all of them: %v, %d", err, b.sets)
	}
}

func TestOldPasswordsAreInTheKeychainOnly(t *testing.T) {
	dir := t.TempDir()
	b, h := newBurp(t), take(t, dir)
	word := "old" + "-word"
	c := b.level[User][string(User)].(map[string]any)[connections].(map[string]any)
	c[socks].(map[string]any)["password"] = word
	c[upstream].(map[string]any)["servers"] = []any{map[string]any{"proxy_host": strings.Repeat("a", 5000) + ".test", "password": word}}
	before := b.text(User)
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
	if b.text(User) != before {
		t.Error("the old settings did not come back")
	}
	if _, err := h.secret(User); err == nil {
		t.Error("they are still in the keychain")
	}
}

func TestRestoringLeavesWhatTheOperatorChanged(t *testing.T) {
	b, h := newBurp(t), take(t, t.TempDir())
	if _, err := h.Point(ctx, b, way); err != nil {
		t.Fatal(err)
	}
	b.level[Project][string(Project)].(map[string]any)[connections].(map[string]any)[socks].(map[string]any)["host"] = "192.0.2.1"
	if r, err := h.Restore(ctx, b); err != nil || len(r.Kept) != 1 || r.Kept[0] != Project || !strings.Contains(b.text(Project), "192.0.2.1") {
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
