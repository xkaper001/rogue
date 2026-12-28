package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// PathKind says what a typed path is for. The path is always on this computer.
type PathKind int

// What a field takes. NoPath gets no suggestions.
const (
	NoPath PathKind = iota
	PathToFile
	PathToFolder
	PathInCommand // the last word of a command, if it looks like a path
)

// Paths are the names that fit what was typed.
type Paths struct {
	Names []string // safe to show. A folder ends in /
	More  int      // how many are left out
	Full  string   // the text with everything added that is certain, or empty
}

const (
	pathsShown = 8
	pathsRead  = 20000 // names of one folder, before Rogue gives up
)

// SuggestPaths lists the names that go on from what was typed. It reads only
// names, and never opens a file. The error says that ctx has ended.
func (a *App) SuggestPaths(ctx context.Context, typed string, kind PathKind) (Paths, error) {
	before, at, ok := pathTyped(typed, kind)
	if !ok {
		return Paths{}, ctx.Err()
	}
	if at == "~" {
		return Paths{Names: []string{"~/"}, Full: before + "~/"}, ctx.Err()
	}
	head, last := at[:strings.LastIndexByte(at, '/')+1], at[strings.LastIndexByte(at, '/')+1:]
	dir := head
	if rest, ok := strings.CutPrefix(head, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return Paths{}, ctx.Err()
		}
		dir = home + "/" + rest
	}
	if dir == "" {
		dir = "."
	}
	found, all := namesLike(ctx, dir, last, kind == PathToFolder)
	if err := ctx.Err(); err != nil || len(found) == 0 {
		return Paths{}, err
	}
	out := Paths{More: max(0, len(found)-pathsShown)}
	for _, n := range found[:min(len(found), pathsShown)] {
		out.Names = append(out.Names, Escape(n))
	}
	if all {
		if more := certain(found, kind); more != last && len(more) >= len(last) {
			out.Full = before + head + more
		}
	}
	return out, nil
}

// pathTyped finds the path in what was typed, as path and splitWords read it.
func pathTyped(typed string, kind PathKind) (before, at string, ok bool) {
	at = strings.TrimLeft(typed, " \t")
	switch kind {
	case PathInCommand:
		if strings.ContainsAny(at, `'"`) {
			return "", "", false
		}
		i := strings.LastIndexAny(at, " \t") + 1
		before, at = at[:i], at[i:]
		return before, at, strings.HasPrefix(at, "/") || strings.HasPrefix(at, "~") || strings.HasPrefix(at, "./") || strings.HasPrefix(at, "../")
	case PathToFile, PathToFolder:
		if at != "" && (at[0] == '\'' || at[0] == '"') {
			at = at[1:]
		} else {
			at = strings.ReplaceAll(at, `\ `, " ")
		}
		if kind == PathToFolder && at != "~" && !strings.Contains(at, "/") {
			return "", "", false // it is the name of a workspace
		}
		return "", at, at != ""
	}
	return "", "", false
}

// namesLike lists the names in a folder that start with some text. If none does,
// capital letters do not matter. All is false if the folder is too large to know.
func namesLike(ctx context.Context, dir, start string, onlyFolders bool) (names []string, all bool) {
	// Without O_DIRECTORY this would wait for ever at a pipe.
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, true
	}
	defer f.Close()
	var same, close []os.DirEntry
	for read := 0; ; {
		some, err := f.ReadDir(256)
		for _, e := range some {
			name := e.Name()
			switch {
			case strings.HasPrefix(name, ".") && !strings.HasPrefix(start, "."):
			case strings.HasPrefix(name, start):
				same = append(same, e)
			case len(name) >= len(start) && strings.EqualFold(name[:len(start)], start):
				close = append(close, e)
			}
		}
		if err != nil {
			all = err == io.EOF
			break
		}
		if read += len(some); read >= pathsRead || ctx.Err() != nil {
			break
		}
	}
	if len(same) == 0 {
		same = close
	}
	slices.SortFunc(same, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	links := 0
	for _, e := range same {
		folder := e.IsDir()
		if e.Type()&os.ModeSymlink != 0 && links < pathsShown && ctx.Err() == nil {
			links++ // looking at every one could take long
			fi, err := os.Stat(filepath.Join(dir, e.Name()))
			folder = err == nil && fi.IsDir()
		}
		if folder {
			names = append(names, e.Name()+"/")
		} else if !onlyFolders {
			names = append(names, e.Name())
		}
	}
	return names, all
}

// certain is how every name starts, as far as it can be typed.
func certain(names []string, kind PathKind) string {
	same := names[0]
	for _, n := range names[1:] {
		i := 0
		for i < len(same) && i < len(n) && same[i] == n[i] {
			i++
		}
		same = same[:i]
	}
	for len(same) > 0 && !utf8.ValidString(same) && utf8.ValidString(names[0]) {
		same = same[:len(same)-1] // it was cut inside a letter
	}
	for i, r := range same {
		odd := hidden(r) || r == utf8.RuneError || r == '\\'
		if kind == PathInCommand {
			odd = odd || unicode.IsSpace(r) || r == '\'' || r == '"'
		}
		if odd {
			return same[:i]
		}
	}
	return same
}
