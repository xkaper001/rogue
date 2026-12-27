package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func (s *server) find(name string) (Tool, error) {
	for _, dir := range s.path {
		p, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return Tool{}, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return Tool{}, err
		}
		return Tool{Name: name, Path: filepath.Join(dir, name), SHA256: hex.EncodeToString(h.Sum(nil))}, nil
	}
	return Tool{}, fmt.Errorf("%s is not installed on the tools host", name)
}

// versionArgs lists the tools Rogue knows and how each tells its version.
var versionArgs = map[string]string{
	"nmap": "--version", "dig": "-v", "whatweb": "--version", "curl": "--version", "ffuf": "-V", "nuclei": "-version",
	"bash": "--version",
}

func (s *server) inventory() []Tool {
	var out []Tool
	for name := range versionArgs {
		if t, err := s.find(name); err == nil {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b Tool) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ToolNames lists the tools Rogue knows, and where a runner looks for them.
func ToolNames() (names, folders []string) {
	return slices.Sorted(maps.Keys(versionArgs)), slices.Clone(toolPath)
}

// VersionCommand is the command that shows a tool's version, or nil.
func VersionCommand(tool string) []string {
	if arg, ok := versionArgs[tool]; ok {
		return []string{tool, arg}
	}
	return nil
}
