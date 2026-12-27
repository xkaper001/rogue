package export

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func text(s string) func(io.Writer) error {
	return func(w io.Writer) error { _, err := io.WriteString(w, s); return err }
}

func TestSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "exports")
	fine := func(string) error { return nil }
	for i, want := range []string{"report.pdf", "report-2.pdf", "report-3.pdf"} {
		path, err := Save(dir, "report.pdf", text(want), fine)
		if err != nil || filepath.Base(path) != want {
			t.Fatal(i, path, err)
		}
		if b, err := os.ReadFile(path); string(b) != want {
			t.Errorf("%q %v", b, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 {
			t.Error(info.Mode(), err)
		}
	}
	broken := errors.New("broken")
	if _, err := Save(dir, "half.pdf", func(w io.Writer) error { _ = text("half")(w); return broken }, fine); !errors.Is(err, broken) {
		t.Error(err)
	}
	if _, err := Save(dir, "unlogged.pdf", text("x"), func(string) error { return broken }); !errors.Is(err, broken) {
		t.Error(err)
	}
	for _, name := range []string{"", "../x", "a/b", "/etc/x", ".hidden", `a\b`, "c:x", "a\x1b", " x"} {
		if _, err := Save(dir, name, text("x"), fine); err == nil {
			t.Errorf("%q was allowed", name)
		}
	}
	if list, err := os.ReadDir(dir); err != nil || len(list) != 3 {
		t.Errorf("%v %v", list, err)
	}
	half := filepath.Join(dir, unfinished+"123")
	if err := os.WriteFile(half, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(Sweep(dir), Sweep(filepath.Join(dir, "nowhere"))); err != nil {
		t.Error(err)
	}
	if list, err := os.ReadDir(dir); err != nil || len(list) != 3 {
		t.Errorf("%v %v", list, err)
	}
	link := filepath.Join(t.TempDir(), "exports")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(link, "x", text("x"), fine); err == nil {
		t.Error("it followed a link")
	}
}
