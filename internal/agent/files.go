package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	mostFile  = 4 << 20
	mostFiles = 5000 // that a search looks at
)

// The agent sees a workspace through these. Rogue's own folder does not exist
// for it, and links are never followed, wherever they lead.
var (
	errNotThere = refused{errors.New("there is no such file or folder in the workspace")}
	errNoText   = refused{errors.New("this is not a text file")}
)

// files opens the workspace. An os.Root cannot be left, whatever a path says.
func (b *toolbox) files() (*os.Root, error) { return os.OpenRoot(b.e.Case().Dir()) }

// inside checks a path part by part, and returns it tidied.
func inside(root *os.Root, name string) (string, fs.FileInfo, error) {
	// A path that starts with a slash starts at the workspace.
	name = path.Clean(strings.TrimLeft(strings.TrimSpace(filepath.ToSlash(name)), "/"))
	if !filepath.IsLocal(name) {
		return "", nil, errNotThere
	}
	info, err := root.Lstat(".")
	if err != nil {
		return "", nil, err
	}
	own, err := root.Lstat(".rogue")
	if err != nil {
		return "", nil, err
	}
	at := ""
	for part := range strings.SplitSeq(name, "/") {
		at = path.Join(at, part)
		if info, err = root.Lstat(at); err != nil {
			return "", nil, errNotThere
		}
		// Comparing the files themselves also covers .ROGUE, and any other
		// spelling that the system takes for the same name.
		if os.SameFile(info, own) || !info.IsDir() && !info.Mode().IsRegular() {
			return "", nil, errNotThere
		}
	}
	return name, info, nil
}

// each visits the files under a folder in order.
func each(ctx context.Context, root *os.Root, from string, visit func(name string, info fs.FileInfo) error) error {
	count := 0
	var walk func(string) error
	walk = func(dir string) error {
		d, err := root.Open(dir)
		if err != nil {
			return err
		}
		list, err := d.ReadDir(-1)
		if err := errors.Join(err, d.Close()); err != nil {
			return err
		}
		names := make([]string, 0, len(list))
		for _, e := range list {
			names = append(names, e.Name())
		}
		slices.Sort(names)
		for _, n := range names {
			if count++; count > mostFiles || ctx.Err() != nil {
				return ctx.Err()
			}
			at, info, err := inside(root, path.Join(dir, n))
			if err != nil {
				continue
			}
			if err := visit(at, info); err != nil {
				return err
			}
			if info.IsDir() {
				if err := walk(at); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(from)
}

func isEvidence(name string) bool {
	first, _, _ := strings.Cut(name, "/")
	return strings.EqualFold(first, "evidence")
}

func (b *toolbox) ls(ctx context.Context, in args) (string, error) {
	root, err := b.files()
	if err != nil {
		return "", err
	}
	defer root.Close()
	dir, info, err := inside(root, in.str("path"))
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return fmt.Sprintf("%s is a file of %d bytes.", dir, info.Size()), nil
	}
	var t table
	err = each(ctx, root, dir, func(name string, info fs.FileInfo) error {
		if path.Dir(name) != path.Clean(dir) || !b.f.Shows(name) {
			return nil
		}
		if info.IsDir() {
			t.row("%s/", name)
		} else {
			t.row("%s, %d bytes", name, info.Size())
		}
		return nil
	})
	return t.done("The folder is empty."), err
}

func (b *toolbox) find(ctx context.Context, in args) (string, error) {
	root, err := b.files()
	if err != nil {
		return "", err
	}
	defer root.Close()
	want := strings.ToLower(in.str("name"))
	var t table
	err = each(ctx, root, ".", func(name string, _ fs.FileInfo) error {
		base := strings.ToLower(path.Base(name))
		if ok, _ := path.Match(want, base); (ok || strings.Contains(base, want)) && b.f.Shows(name) {
			t.row("%s", name)
		}
		return nil
	})
	return t.done("No file has such a name."), err
}

// load reads a text file.
func load(root *os.Root, name string) (string, error) {
	f, err := root.Open(name)
	if err != nil {
		return "", errNotThere
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", errNotThere
	}
	raw, err := io.ReadAll(io.LimitReader(f, mostFile))
	if err != nil {
		return "", err
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", errNoText
	}
	return strings.ToValidUTF8(string(raw), "?"), nil
}

func (b *toolbox) read(ctx context.Context, in args) (string, error) {
	root, err := b.files()
	if err != nil {
		return "", err
	}
	defer root.Close()
	name, info, err := inside(root, in.str("path"))
	if err != nil {
		return "", err
	}
	switch {
	case info.IsDir():
		return "", refuse("%s is a folder. Use ls.", name)
	case isEvidence(name):
		return "", refuse("Use get_evidence with its ID to read evidence.")
	}
	raw, err := load(root, name)
	if err != nil {
		return "", err
	}
	return b.shared(ctx, name, b.f.short(ctx, pick(b.f.full(raw), in), name))
}

func (b *toolbox) grep(ctx context.Context, in args) (string, error) {
	root, err := b.files()
	if err != nil {
		return "", err
	}
	defer root.Close()
	from, info, err := inside(root, in.str("path"))
	if err != nil {
		return "", err
	}
	want, skipped := strings.ToLower(in.str("text")), false
	var t table
	look := func(name string, info fs.FileInfo) error {
		if info.IsDir() {
			return nil
		}
		if isEvidence(name) {
			skipped = true
			return nil
		}
		raw, err := load(root, name)
		if err != nil || !b.f.Shows(name) {
			return nil
		}
		i := 0
		for line := range strings.Lines(b.f.full(raw)) {
			if i++; strings.Contains(strings.ToLower(line), want) {
				t.row("%s: %s", name, line[:min(len(line), 400)])
			}
		}
		return nil
	}
	if info.IsDir() {
		err = each(ctx, root, from, look)
	} else {
		err = look(from, info)
	}
	if err != nil {
		return "", err
	}
	note := ""
	if skipped {
		note = "\nEvidence was not searched. Use get_evidence for that."
	}
	if t.Len() == 0 {
		return "No line holds that text." + note, nil
	}
	out, err := b.shared(ctx, fmt.Sprintf("lines with %q", in.str("text")), b.f.short(ctx, t.done(""), "in the files"))
	return out + note, err
}
