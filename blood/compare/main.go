// Command compare checks the Blood app against this Go app: both read the same
// inputs, and every answer has to be the same.
//
//	compare make FILE          writes the inputs
//	compare check FILE ANSWERS compares the answers of the Blood program
//	compare colours GO BLOOD   compares how the screens look
//	compare settings HOW       makes, touches or shows settings
//	compare case-... DIR       works with a made-up workspace, see cases.go
package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// A task is one thing both apps can do.
type task struct {
	steady bool // Go always gives the same answer
	name   string
	// inputs makes the fields of each question.
	inputs func(m *maker) [][]string
	// answers are the lines that are right. There can be more than one where Go
	// goes through a map in any order.
	answers func(in []string) []string
	// known says why a different answer is fine, or "".
	known func(in []string, want, got string) string
}

// settings works with the settings in ROGUE_HOME, see _inside/compare/settings.go.
var settings = func(string) error { return errors.New("only the copy that compare.sh makes can do that") }

func main() {
	if len(os.Args) < 3 {
		fail("say make or check, and a file")
	}
	var err error
	switch {
	case os.Args[1] == "make":
		err = makeInputs(os.Args[2])
	case os.Args[1] == "settings":
		err = settings(os.Args[2])
	case strings.HasPrefix(os.Args[1], "case-"):
		err = workspace(os.Args[1], os.Args[2], os.Args[3:])
	case os.Args[1] == "colours" && len(os.Args) == 4:
		err = colours(os.Args[2], os.Args[3])
	case os.Args[1] == "check" && len(os.Args) == 4:
		err = check(os.Args[2], os.Args[3])
	default:
		err = fmt.Errorf("there is no %q", os.Args[1])
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(why string) {
	fmt.Fprintln(os.Stderr, why)
	os.Exit(1)
}

// tries is how often Go may answer again, because of the order of its maps.
func (t task) tries() int {
	if t.steady {
		return 0
	}
	return 5000
}

func makeInputs(file string) error {
	f, err := os.Create(file)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, t := range tasks {
		m := &maker{rnd: rand.New(rand.NewPCG(20270101, 7))}
		seen := map[string]bool{}
		for _, in := range t.inputs(m) {
			line := t.name
			for _, x := range in {
				line += "\t" + base64.StdEncoding.EncodeToString([]byte(x))
			}
			if !seen[line] {
				seen[line] = true
				fmt.Fprintln(w, line)
			}
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

func check(inputs, answers string) error {
	in, err := os.Open(inputs)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Open(answers)
	if err != nil {
		return err
	}
	defer out.Close()
	a, b := lines(in), lines(out)
	count, bad, fine := map[string]int{}, map[string]int{}, map[string]map[string]int{}
	byName := map[string]task{}
	for _, t := range tasks {
		byName[t.name] = t
		fine[t.name] = map[string]int{}
	}
	for a.Scan() {
		f := strings.Split(a.Text(), "\t")
		t, ok := byName[f[0]]
		if !ok || !b.Scan() {
			return fmt.Errorf("the answers stop at %q", f[0])
		}
		var fields []string
		for _, x := range f[1:] {
			raw, err := base64.StdEncoding.DecodeString(x)
			if err != nil {
				return err
			}
			fields = append(fields, string(raw))
		}
		count[t.name]++
		want := t.answers(fields)
		if slices.Contains(want, b.Text()) {
			continue
		}
		if t.known != nil {
			if why := t.known(fields, want[0], b.Text()); why != "" {
				fine[t.name][why]++
				continue
			}
		}
		for range t.tries() { // Go goes through its maps in any order
			if slices.Contains(want, b.Text()) {
				break
			}
			want = append(want, t.answers(fields)...)
		}
		if slices.Contains(want, b.Text()) {
			continue
		}
		if bad[t.name]++; bad[t.name] <= shown {
			fmt.Printf("%s %q\n    go    %s\n    blood %s\n", t.name, fields, want[0], b.Text())
		}
	}
	if b.Scan() {
		return fmt.Errorf("there are more answers than questions")
	}
	total, wrong := 0, 0
	for _, t := range tasks {
		total, wrong = total+count[t.name], wrong+bad[t.name]
		fmt.Printf("%-10s %7d compared, %d differ\n", t.name, count[t.name], bad[t.name])
		for why, n := range fine[t.name] {
			fmt.Printf("%-10s %7d differ as expected: %s\n", "", n, why)
		}
	}
	fmt.Printf("%-10s %7d compared, %d differ\n", "all", total, wrong)
	if wrong > 0 {
		return fmt.Errorf("the two apps do not agree")
	}
	return nil
}

// shown is how many differences of each task are printed.
const shown = 30

func lines(f *os.File) *bufio.Scanner {
	s := bufio.NewScanner(f)
	s.Buffer(nil, 64<<20)
	return s
}

// row writes the fields of an answer. Signs that would break the line are
// escaped, and a byte that is no letter looks as it does in Blood.
func row(fields ...any) string {
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte('\t')
		}
		for _, r := range fmt.Sprint(f) {
			if r < ' ' || r == '\\' {
				fmt.Fprintf(&b, "\\x%02x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// maker makes up inputs. The same seed always gives the same ones.
type maker struct{ rnd *rand.Rand }

// fromTests returns every text in the Go tests of a package, and the text that
// is joined from them with +.
func fromTests(pkg string) []string {
	files, err := filepath.Glob(filepath.Join("internal", pkg, "*_test.go"))
	if err != nil || len(files) == 0 {
		fail("run this from the top folder of the repository")
	}
	var out []string
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			fail(err.Error())
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := text(e); ok {
					out = append(out, s)
				}
			}
			return true
		})
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func text(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.BinaryExpr:
		a, ok1 := text(e.X)
		b, ok2 := text(e.Y)
		return a + b, ok1 && ok2 && e.Op == token.ADD
	}
	return "", false
}

// more returns the seeds and n changed ones.
func (m *maker) more(seeds []string, n int, bits ...string) []string {
	out := slices.Clone(seeds)
	for range n {
		out = append(out, m.change(seeds, bits))
	}
	return out
}

func (m *maker) pick(from []string) string { return from[m.rnd.IntN(len(from))] }

// some picks up to most of them.
func (m *maker) some(from []string, most int) []string {
	var out []string
	for range m.rnd.IntN(most + 1) {
		out = append(out, m.pick(from))
	}
	return out
}

func (m *maker) change(seeds, bits []string) string {
	s := m.pick(seeds)
	for range 1 + m.rnd.IntN(3) {
		at := m.rnd.IntN(len(s) + 1)
		switch m.rnd.IntN(6) {
		case 0: // leave something out
			s = s[:at] + s[min(len(s), at+1+m.rnd.IntN(3)):]
		case 1, 2: // put something in
			s = s[:at] + m.pick(bits) + s[at:]
		case 3: // put something in place of a letter
			s = s[:at] + m.pick(bits) + s[min(len(s), at+1):]
		case 4: // join two
			other := m.pick(seeds)
			s = s[:at] + other[m.rnd.IntN(len(other)+1):]
		case 5: // say a part twice
			to := min(len(s), at+1+m.rnd.IntN(12))
			s = s[:to] + s[at:]
		}
	}
	return s
}

// valid is the text with each bad byte as the mark for one.
func valid(s string) string { return string([]rune(s)) }

func allValid(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = valid(s)
	}
	return out
}

// each makes one question of each text.
func each(list []string) [][]string {
	out := make([][]string, len(list))
	for i, s := range list {
		out[i] = []string{s}
	}
	return out
}
