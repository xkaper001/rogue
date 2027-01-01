package app_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// oldNames finds a mode under the name it had before there were three of them.
var oldNames = regexp.MustCompile(`\b(Direct|Assist|Autonomous)\b|\b(direct|assist|autonomous) mode\b|\bfour modes\b`)

// phases are the lines of the build order that name what was built, and the one
// that says what those modes are called now.
var phases = regexp.MustCompile(`^[0-9]+\. \*\*(Direct|Assist|Autonomous) mode|^The modes were called Direct, Assist, Learn and Autonomous while`)

// allowed are the places that have to know the old names.
var allowed = map[string]string{
	"internal/app/agent.go":    "reads what older versions saved",
	"internal/app/timeline.go": "says what a mode was called when it was chosen",
}

func short(s string) string {
	s = strings.TrimSpace(s)
	return s[:min(len(s), 200)]
}

// Nothing that people or the AI read names a mode that is gone: no text in the
// code, no prompt, no lesson, no saved picture of a screen, no current doc and no
// drawing. Two drawings keep their file names.
func TestNothingNamesAnOldMode(t *testing.T) {
	root := filepath.Join("..", "..")
	looked := 0
	check := func(file, where, text string) {
		looked++
		if word := oldNames.FindString(text); word != "" && allowed[file] == "" {
			t.Errorf("%s:%s names %q: %s", file, where, word, short(text))
		}
	}
	walk := func(dir string, f func(name, path string)) {
		if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				name, _ := filepath.Rel(root, path)
				f(filepath.ToSlash(name), path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	lines := func(name, path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			check(name, strconv.Itoa(i+1), line)
		}
	}
	code := func(name, path string) {
		switch {
		case strings.Contains(name, "/testdata/"), strings.HasSuffix(name, ".yaml"):
			lines(name, path)
		case !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go"):
		default:
			set := token.NewFileSet()
			file, err := parser.ParseFile(set, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if s, ok := n.(*ast.BasicLit); ok && s.Kind == token.STRING {
					if text, err := strconv.Unquote(s.Value); err == nil {
						check(name, strconv.Itoa(set.Position(s.Pos()).Line), text)
					}
				}
				return true
			})
		}
	}
	docs := func(name, path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if line = strings.NewReplacer("Assist.html", "", "Autonomous.html", "", "Assist (Plan, a step waits)", "", "Autonomous (Auto)", "").Replace(line); !phases.MatchString(line) {
				check(name, strconv.Itoa(i+1), line)
			}
		}
	}
	walk("internal", code)
	walk("cmd", code)
	walk("docs", func(name, path string) {
		if name != "docs/decisions.md" && !strings.HasPrefix(name, "docs/reviews/") { // history stays as it was written
			docs(name, path)
		}
	})
	for _, name := range []string{"README.md", "AGENTS.md"} {
		docs(name, filepath.Join(root, name))
	}
	if looked < 1000 {
		t.Errorf("only %d texts were found", looked)
	}
}
