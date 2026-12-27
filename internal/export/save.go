package export

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const unfinished = ".unfinished-"

// Sweep removes what was left half written when Rogue was killed. Run it only
// when a workspace opens.
func Sweep(folder string) error {
	list, err := os.ReadDir(folder)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, x := range list {
		if strings.HasPrefix(x.Name(), unfinished) {
			err = errors.Join(err, os.Remove(filepath.Join(folder, x.Name())))
		}
	}
	return err
}

// Save writes a file into a folder that only the operator can read. The name
// gets a number if there is such a file already, because nothing is ever
// replaced. If anything goes wrong there is no file at all. Done runs once the
// file is in place, and if it fails the file goes away again.
func Save(folder, name string, write func(io.Writer) error, done func(name string) error) (path string, err error) {
	if err := safe(name); err != nil || strings.Contains(name, "/") {
		return "", errors.Join(fmt.Errorf("a file cannot be called %q", name), err)
	}
	if err := os.Mkdir(folder, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	// A link in place of the folder could lead anywhere.
	if info, err := os.Lstat(folder); err != nil {
		return "", err
	} else if !info.IsDir() {
		return "", fmt.Errorf("%s is not a folder", folder)
	}
	f, err := os.CreateTemp(folder, unfinished+"*") // mode 0600
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, os.Remove(f.Name())) }()
	if err := errors.Join(write(f), f.Sync(), f.Close()); err != nil {
		return "", err
	}
	ext := filepath.Ext(name)
	for i := 1; i < 1000; i++ {
		try := name
		if i > 1 {
			try = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, ext), i, ext)
		}
		path = filepath.Join(folder, try)
		if err = os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
			continue
		} else if err != nil {
			return "", err
		}
		if err := done(try); err != nil {
			return "", errors.Join(err, os.Remove(path))
		}
		return path, nil
	}
	return "", fmt.Errorf("there are too many files called %s", name)
}

// safe refuses a name that could end up outside the folder it is unpacked in.
func safe(name string) error {
	bad := name == "" || len(name) > 200 || strings.ContainsAny(name, `\:`) || strings.IndexFunc(name, Hidden) >= 0
	for part := range strings.SplitSeq(name, "/") {
		bad = bad || part == "" || strings.HasPrefix(part, ".") || strings.TrimSpace(part) != part
	}
	if bad {
		return errors.New("the name of the file is not safe")
	}
	return nil
}
