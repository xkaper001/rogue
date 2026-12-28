package app_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app"
)

func TestSuggestPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	for _, d := range []string{"Downloads/scans", "Documents", ".ssh", "Work space", "bad\x1b[2Jname", "Ärger", "Äste"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"Downloads/monday.xml", "Downloads/monday-2.xml", "Downloads/.part", "notes.txt", "it's"} {
		if err := os.WriteFile(filepath.Join(home, f), nil, 0); err != nil { // nobody may read them
			t.Fatal(err)
		}
	}
	if err := os.Symlink("Downloads", filepath.Join(home, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, folder, command := app.PathToFile, app.PathToFolder, app.PathInCommand
	for _, c := range []struct {
		typed string
		kind  app.PathKind
		names string
		full  string
	}{
		{"", file, "", ""},
		{"~", file, "~/", "~/"},
		{"~/Do", file, "Documents/ Downloads/", ""},
		{"~/Dow", file, "Downloads/", "~/Downloads/"},
		{"~/dow", file, "Downloads/", "~/Downloads/"},
		{"~/do", file, "Documents/ Downloads/", "~/Do"},
		{home + "/Downloads/", file, "monday-2.xml monday.xml scans/", ""},
		{"~/Downloads/m", file, "monday-2.xml monday.xml", "~/Downloads/monday"},
		{"~/Downloads/m", folder, "", ""},
		{"~/Downloads/", folder, "scans/", "~/Downloads/scans/"},
		{"~/Downloads/.", file, ".part", "~/Downloads/.part"},
		{"~/.s", file, ".ssh/", "~/.ssh/"},
		{"~/li", folder, "link/", "~/link/"},
		{"link/s", file, "scans/", "link/scans/"},
		{"no", file, "notes.txt", "notes.txt"},
		{"notes.txt", file, "notes.txt", ""},
		{"Dow", folder, "", ""}, // the name of a workspace
		{`~/Work\ sp`, file, "Work space/", "~/Work space/"},
		{"'~/Work sp", file, "Work space/", "~/Work space/"},
		{"~/bad", file, `bad\u001b[2Jname/`, ""}, // it cannot be typed
		{"~/Ä", file, "Ärger/ Äste/", ""},
		{"~/pipe/", file, "", ""}, // looking into it would wait for ever
		{"~/nowhere/x", file, "", ""},
		{"ghidra ~/Dow", command, "Downloads/", "ghidra ~/Downloads/"},
		{"~/Wo", command, "Work space/", "~/Work"},
		{"ghidra Dow", command, "", ""},
		{"127.0.0.1:9000/m", command, "", ""},
		{"'~/Dow", command, "", ""},
		{"~/Dow", app.NoPath, "", ""},
	} {
		got, err := (&app.App{}).SuggestPaths(t.Context(), c.typed, c.kind)
		if names := strings.Join(got.Names, " "); err != nil || names != c.names || got.Full != c.full || got.More != 0 {
			t.Errorf("%q for %d: %q, %q, %d more, %v", c.typed, c.kind, names, got.Full, got.More, err)
		}
	}
}

func TestSuggestPathsInALargeFolder(t *testing.T) {
	dir := t.TempDir()
	for i := range 300 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("scan-%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := (&app.App{}).SuggestPaths(t.Context(), dir+"/s", app.PathToFile)
	if err != nil || len(got.Names) != 8 || got.More != 292 || got.Full != dir+"/scan-" || !slices.IsSorted(got.Names) {
		t.Errorf("%+v, %v", got, err)
	}
	ended, stop := context.WithDeadline(t.Context(), time.Now())
	defer stop()
	if got, err := (&app.App{}).SuggestPaths(ended, dir+"/s", app.PathToFile); err == nil || got.Full != "" {
		t.Errorf("after it was stopped: %+v, %v", got, err)
	}
}

func TestAWordListOfYourOwn(t *testing.T) {
	_, ws := lab(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, "my words.txt"), []byte("admin\nlogin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"url": "http://app.acme.test/", "words": "~/my words.txt"}
	if c, err := ws.Check(ctx, "content_discovery", fields, ""); err != nil || fields["words"] != "~/my words.txt" {
		t.Errorf("%+v, %v", c, err)
	}
	fields["words"] = "~/nothing.txt"
	if _, err := ws.Check(ctx, "content_discovery", fields, ""); err == nil {
		t.Error("a missing list was taken")
	}
	for _, o := range app.Options("content_discovery") {
		if (o.Path == app.PathToFile) != (o.Name == "words") {
			t.Errorf("%s takes a path: %v", o.Name, o.Path)
		}
	}
}
