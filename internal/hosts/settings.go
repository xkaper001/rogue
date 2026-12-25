package hosts

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// FromSettings lists the names in the operator's SSH settings, in their order.
// It leaves out patterns, which stand for more than one computer.
func FromSettings() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return names(filepath.Join(home, ".ssh"), "config", 0)
}

func names(dir, file string, depth int) (out []string) {
	if rest, ok := strings.CutPrefix(file, "~/"); ok {
		file = filepath.Join(filepath.Dir(dir), rest)
	} else if !filepath.IsAbs(file) {
		file = filepath.Join(dir, file)
	}
	found, _ := filepath.Glob(file)
	for _, name := range found {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		for lines := bufio.NewScanner(f); lines.Scan(); {
			// Both "Host name" and "Host=name" are allowed.
			text := strings.TrimSpace(lines.Text())
			end := strings.IndexAny(text, " \t=")
			if end < 0 {
				continue
			}
			words := append([]string{text[:end]}, strings.Fields(strings.TrimPrefix(strings.TrimSpace(text[end:]), "="))...)
			for _, w := range words[1:] {
				w = strings.Trim(w, `"`)
				switch {
				case strings.HasPrefix(w, "#"):
				case strings.EqualFold(words[0], "include") && depth < 8:
					for _, n := range names(dir, w, depth+1) {
						if !slices.Contains(out, n) {
							out = append(out, n)
						}
					}
					continue
				case strings.EqualFold(words[0], "host") && !strings.ContainsAny(w, "*?!") && (Host{Name: w}).Check() == nil && !slices.Contains(out, w):
					out = append(out, w)
					continue
				}
				if strings.HasPrefix(w, "#") {
					break
				}
			}
		}
		_ = f.Close()
	}
	return out
}

// Resolved is what ssh makes of a name.
type Resolved struct{ User, Address, Port string }

// Resolve asks ssh what the operator's settings say about a host. It contacts
// nobody.
func Resolve(ctx context.Context, h Host) (Resolved, error) {
	if err := h.Check(); err != nil {
		return Resolved{}, err
	}
	args := []string{"-G"}
	if h.User != "" {
		args = append(args, "-l", h.User)
	}
	out, err := exec.CommandContext(ctx, "ssh", append(args, "--", h.Name)...).Output()
	if err != nil {
		return Resolved{}, err
	}
	var r Resolved
	for line := range strings.Lines(string(out)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch name {
		case "user":
			r.User = value
		case "hostname":
			r.Address = value
		case "port":
			r.Port = value
		}
	}
	return r, nil
}
