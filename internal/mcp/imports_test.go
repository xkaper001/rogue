package mcp

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyThisPackageKnowsTheLibrary(t *testing.T) {
	seen := 0
	err := filepath.WalkDir("../..", func(name string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(name, ".go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			if strings.HasPrefix(strings.Trim(i.Path.Value, `"`), "github.com/modelcontextprotocol/") {
				if seen++; !strings.HasPrefix(filepath.ToSlash(name), "../../internal/mcp/") {
					t.Errorf("%s imports %s", name, i.Path.Value)
				}
			}
		}
		return nil
	})
	if err != nil || seen == 0 {
		t.Errorf("%d imports, %v", seen, err)
	}
}
