package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/casefile"
)

var ctx = context.Background()

func newCase(t *testing.T) *casefile.Case {
	t.Helper()
	c, err := casefile.Create(ctx, filepath.Join(t.TempDir(), "acme"), "acme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func files(t *testing.T, c *casefile.Case) []string {
	t.Helper()
	f, err := filepath.Glob(filepath.Join(c.Dir(), "evidence", "*"))
	hidden, err2 := filepath.Glob(filepath.Join(c.Dir(), "evidence", ".*"))
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	return append(f, hidden...)
}

func TestSaveKeepsTheExactBytes(t *testing.T) {
	c := newCase(t)
	raw := "\x1b[31mred\x00\xff password: hunter2\r\n"
	e, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(raw))
	if e.ID() != "E-001" || e.SHA256 != hex.EncodeToString(sum[:]) || e.Size != int64(len(raw)) {
		t.Errorf("saved %+v", e)
	}
	p := filepath.Join(c.Dir(), "evidence", e.File)
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file: %v, %v", fi, err)
	}
	r, err := Open(ctx, c, e.Number)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _ := io.ReadAll(r); string(got) != raw {
		t.Errorf("read back %q", got)
	}
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
	two, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Note}, strings.NewReader(""))
	if err != nil || two.ID() != "E-002" {
		t.Errorf("second: %+v, %v", two, err)
	}
}

func TestChangedFileIsNoticed(t *testing.T) {
	c := newCase(t)
	e, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, strings.NewReader("original"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(c.Dir(), "evidence", e.File)
	if err := os.WriteFile(p, []byte("0riginal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, c, e.Number); !errors.Is(err, ErrChanged) {
		t.Errorf("an edited file: %v", err)
	}
	_ = os.Remove(p)
	if _, err := Open(ctx, c, e.Number); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if err := os.Symlink("/etc/hosts", p); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, c, e.Number); err == nil {
		t.Error("a link was followed out of the workspace")
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("connection lost") }

func TestFailedSaveLeavesNothing(t *testing.T) {
	c := newCase(t)
	in := io.MultiReader(strings.NewReader("half"), brokenReader{})
	if _, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, in); err == nil {
		t.Error("a broken read was saved as if it were complete")
	}
	if _, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: "rumour"}, strings.NewReader("x")); err == nil {
		t.Error("an unknown kind was saved")
	}
	if left := files(t, c); len(left) != 0 {
		t.Errorf("files left behind: %v", left)
	}
	if e, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output, Incomplete: true}, strings.NewReader("x")); err != nil || e.Number != 1 || !e.Incomplete {
		t.Errorf("after failures: %+v, %v", e, err)
	}
}

// everything returns the bytes of every file in the workspace.
func everything(t *testing.T, c *casefile.Case) []byte {
	t.Helper()
	var all bytes.Buffer
	err := filepath.WalkDir(c.Dir(), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		all.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.Bytes()
}

func TestDeleteRemovesEveryCopy(t *testing.T) {
	c := newCase(t)
	const word = "zebracorn"
	e, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output, SearchText: "found " + word + " here"}, strings.NewReader("raw "+word))
	if err != nil {
		t.Fatal(err)
	}
	backups := filepath.Join(c.Dir(), ".rogue", "backups")
	if err := errors.Join(os.MkdirAll(backups, 0o700), os.WriteFile(filepath.Join(backups, "case-v1-x.sqlite"), []byte(word), 0o600)); err != nil {
		t.Fatal(err)
	}
	if hits, err := c.Search(ctx, "zebra"); err != nil || len(hits) != 1 || hits[0].Record != "E-001" {
		t.Fatalf("search before: %v, %v", hits, err)
	}
	if !bytes.Contains(everything(t, c), []byte(word)) {
		t.Fatal("the test looks in the wrong place")
	}
	if err := Delete(ctx, c, e.Number, "operator", ""); err == nil {
		t.Error("deleted without a reason")
	}
	if err := Delete(ctx, c, e.Number, "agent", "because"); err == nil {
		t.Error("the agent deleted evidence")
	}
	if err := Delete(ctx, c, e.Number, "operator", "the client asked"); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(everything(t, c), []byte(word)) {
		t.Error("the word is still in the workspace")
	}
	if hits, _ := c.Search(ctx, "zebra"); len(hits) != 0 {
		t.Errorf("search after: %v", hits)
	}
	got, err := c.Evidence(ctx, e.Number)
	if err != nil || got.SHA256 != e.SHA256 || got.DeletedBy != "operator" || got.Reason != "the client asked" || got.DeletedAt.IsZero() {
		t.Errorf("the record should stay: %+v, %v", got, err)
	}
	if _, err := Open(ctx, c, e.Number); !errors.Is(err, ErrDeleted) {
		t.Errorf("opening it: %v", err)
	}
	if err := Delete(ctx, c, e.Number, "operator", "again"); !errors.Is(err, ErrDeleted) {
		t.Errorf("deleting twice: %v", err)
	}
	if _, err := c.VerifyLog(ctx); err != nil {
		t.Error(err)
	}
}

func TestCleanFinishesWhatACrashInterrupted(t *testing.T) {
	c := newCase(t)
	keep, err1 := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, strings.NewReader("keep"))
	gone, err2 := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, strings.NewReader("gone"))
	// Rogue stopped after the record was marked, before the file was removed.
	err3 := c.DeleteEvidence(ctx, gone.Number, "operator", "asked")
	// And while a file was being written.
	err4 := os.WriteFile(filepath.Join(c.Dir(), "evidence", tempPrefix+"123"), []byte("half"), 0o600)
	// A file someone put there on purpose is not ours to remove.
	err5 := os.WriteFile(filepath.Join(c.Dir(), "evidence", "my-notes.txt"), []byte("mine"), 0o600)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		t.Fatal(err)
	}
	if err := Clean(ctx, c); err != nil {
		t.Fatal(err)
	}
	left := strings.Join(files(t, c), " ")
	if strings.Contains(left, gone.File) || strings.Contains(left, tempPrefix) || !strings.Contains(left, keep.File) || !strings.Contains(left, "my-notes.txt") {
		t.Errorf("left: %s", left)
	}
}

func TestDeleteLeavesASaveInProgressAlone(t *testing.T) {
	c := newCase(t)
	old, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, strings.NewReader("old"))
	if err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	done := make(chan error)
	go func() {
		_, err := Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Output}, r)
		done <- err
	}()
	_, err1 := io.WriteString(w, "a long scan")
	err2 := Delete(ctx, c, old.Number, "operator", "asked")
	err3 := w.Close()
	if err := errors.Join(err1, err2, err3, <-done); err != nil {
		t.Error(err)
	}
}
