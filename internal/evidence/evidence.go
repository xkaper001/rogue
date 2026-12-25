// Package evidence saves raw output unaltered, before anything reads it.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xkaper001/rogue/internal/casefile"
)

var (
	// ErrChanged means the file no longer matches the hash taken when it was saved.
	ErrChanged = errors.New("this evidence was changed after it was saved")
	// ErrDeleted means a person removed the content.
	ErrDeleted = casefile.ErrDeleted
)

const tempPrefix = ".saving-"

func folder(c *casefile.Case) string { return filepath.Join(c.Dir(), "evidence") }

// Save writes everything from r to the case with its SHA-256. If any part
// fails, nothing is kept and the error says so. To keep output that was cut
// off, save what arrived with Incomplete set.
func Save(ctx context.Context, c *casefile.Case, actor string, n casefile.NewEvidence, r io.Reader) (_ casefile.Evidence, err error) {
	f, err := os.CreateTemp(folder(c), tempPrefix+"*") // mode 600
	if err != nil {
		return casefile.Evidence{}, err
	}
	keep := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(keep)
		}
	}()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, hash), r)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return casefile.Evidence{}, err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	// The random part keeps two identical results apart.
	name := sum[:16] + "-" + strings.TrimPrefix(filepath.Base(f.Name()), tempPrefix) + ".raw"
	if err = os.Rename(f.Name(), filepath.Join(folder(c), name)); err != nil {
		return casefile.Evidence{}, err
	}
	keep = filepath.Join(folder(c), name)
	if err = syncDir(folder(c)); err != nil {
		return casefile.Evidence{}, err
	}
	return c.AddEvidence(ctx, actor, n, name, sum, size)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Open returns the content after checking it against its hash.
func Open(ctx context.Context, c *casefile.Case, number int64) (io.ReadCloser, error) {
	e, err := c.Evidence(ctx, number)
	if err != nil {
		return nil, err
	}
	if !e.DeletedAt.IsZero() {
		return nil, ErrDeleted
	}
	f, err := os.OpenFile(filepath.Join(folder(c), filepath.Base(e.File)), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, f)
	if err == nil && hex.EncodeToString(hash.Sum(nil)) != e.SHA256 {
		err = ErrChanged
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// Delete removes the content of one piece of evidence, and everything copied
// from it. The record stays. Rogue cannot promise the data is gone from the
// disk itself.
func Delete(ctx context.Context, c *casefile.Case, number int64, who, reason string) error {
	e, err := c.Evidence(ctx, number)
	if err != nil {
		return err
	}
	if err := c.DeleteEvidence(ctx, number, who, reason); err != nil {
		return err
	}
	return errors.Join(os.Remove(filepath.Join(folder(c), filepath.Base(e.File))), syncDir(folder(c)))
}

// Clean finishes work a crash interrupted: files of deleted evidence, and
// files that were only half written. Run it only when a workspace
// opens, before anything is being saved.
func Clean(ctx context.Context, c *casefile.Case) error {
	deleted, err := c.DeletedEvidence(ctx)
	if err != nil {
		return err
	}
	remove, err := filepath.Glob(filepath.Join(folder(c), tempPrefix+"*"))
	if err != nil {
		return err
	}
	for _, e := range deleted {
		remove = append(remove, filepath.Join(folder(c), filepath.Base(e.File)))
	}
	var errs []error
	for _, name := range remove {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, syncDir(folder(c)))...)
}
