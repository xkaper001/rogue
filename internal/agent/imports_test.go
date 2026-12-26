package agent

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// The library for AI services changes often, so one file knows it.
func TestOnlyOneFileKnowsTheLibrary(t *testing.T) {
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
			if strings.HasPrefix(strings.Trim(i.Path.Value, `"`), "charm.land/fantasy") {
				if seen++; filepath.ToSlash(name) != "../../internal/agent/model.go" {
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
