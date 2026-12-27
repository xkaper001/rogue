package export

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"iter"
	"time"
)

// File is one file of a bundle.
type File struct {
	Name     string // such as evidence/E-001.txt
	Write    func(io.Writer) error
	Original string // the SHA-256 of what it was made from, before anything was hidden
}

// Manifest says what is in a bundle, what is not, and why.
type Manifest struct {
	Workspace string    `json:"workspace"`
	Made      string    `json:"made"`
	Log       string    `json:"log"` // the latest hash, or that it was changed
	Hidden    bool      `json:"passwords_and_keys_hidden"`
	Aliases   bool      `json:"names_replaced"`
	Notes     []string  `json:"notes"`
	Files     []Entry   `json:"files"`
	Deleted   []Missing `json:"deleted_evidence"`
	LeftOut   []Missing `json:"left_out"`
}

// Entry is one file in the manifest.
type Entry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Original string `json:"original_sha256,omitempty"`
	Changed  bool   `json:"differs_from_original"`
}

// Missing is something that is not in the bundle.
type Missing struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Bundle writes the files and then manifest.json as a zip. Whatever makes the
// files may still add to the manifest what it had to leave out.
func Bundle(w io.Writer, now time.Time, m *Manifest, files iter.Seq2[File, error]) error {
	z := zip.NewWriter(w)
	add := func(name string) (io.Writer, error) {
		if err := safe(name); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now.UTC()}
		h.SetMode(0o600)
		return z.CreateHeader(h)
	}
	seen := map[string]bool{"manifest.json": true}
	for f, err := range files {
		if err != nil {
			return err
		}
		if seen[f.Name] {
			return fmt.Errorf("%s would be in the zip twice", f.Name)
		}
		seen[f.Name] = true
		out, err := add(f.Name)
		if err != nil {
			return err
		}
		c := &counter{hash: sha256.New()}
		if err := f.Write(io.MultiWriter(out, c)); err != nil {
			return err
		}
		e := Entry{Name: f.Name, Size: c.size, SHA256: c.sum(), Original: f.Original}
		e.Changed = e.Original != "" && e.Original != e.SHA256
		m.Files = append(m.Files, e)
	}
	b, err := plainJSON(m)
	if err != nil {
		return err
	}
	out, err := add("manifest.json")
	if err != nil {
		return err
	}
	if _, err := out.Write(b); err != nil {
		return err
	}
	return z.Close()
}

type counter struct {
	hash interface {
		io.Writer
		Sum([]byte) []byte
	}
	size int64
}

func (c *counter) Write(p []byte) (int, error) {
	c.size += int64(len(p))
	return c.hash.Write(p)
}

func (c *counter) sum() string { return hex.EncodeToString(c.hash.Sum(nil)) }
