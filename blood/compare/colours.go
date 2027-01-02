package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// colours compares how the two apps draw the same screens, cell by cell. Each folder has a
// file for every picture, as _inside/ui/cells_test.go writes it. That the texts are the
// same is for the tests of the Blood app, so a row whose text is meant to differ is only
// checked for the same looks in the same order.
func colours(theirs, ours string) error {
	names, err := namesIn(theirs)
	if err != nil {
		return err
	}
	got, err := namesIn(ours)
	if err != nil {
		return err
	}
	for _, name := range got {
		if !slices.Contains(names, name) {
			return fmt.Errorf("only the Blood app drew %s", name)
		}
	}
	for name := range notDrawn {
		if !slices.Contains(names, name) || slices.Contains(got, name) {
			return fmt.Errorf("%s is listed as not drawn by Blood, and that is not so", name)
		}
	}
	screens, rows, cells, bad, left := 0, 0, 0, 0, 0
	fine := map[string]int{}
	for _, name := range names {
		if !slices.Contains(got, name) {
			if notDrawn[name] == "" {
				return fmt.Errorf("the Blood app does not draw %s, and nobody says why", name)
			}
			left++
			continue
		}
		a, err := drawn(filepath.Join(theirs, name))
		if err != nil {
			return err
		}
		b, err := drawn(filepath.Join(ours, name))
		if err != nil {
			return err
		}
		if len(a) != len(b) {
			return fmt.Errorf("%s: %d screens, and %d in Blood", name, len(a), len(b))
		}
		wrong := 0
		for i := range a {
			if a[i].title != b[i].title {
				return fmt.Errorf("%s: %q is beside %q", name, a[i].title, b[i].title)
			}
			screens++
			for _, p := range besides(a[i].rows, b[i].rows) {
				rows++
				cells += len(p[0])
				why := differs(p[0], p[1])
				if why == "" {
					continue
				}
				if reason := meant(name, textOf(p[0]), textOf(p[1])); reason != "" {
					fine[reason]++
					continue
				}
				if wrong++; wrong <= 6 {
					fmt.Printf("%s, %s: %s\n", name, a[i].title, why)
				}
			}
		}
		bad += wrong
		if wrong > 6 {
			fmt.Printf("%s: %d rows differ\n", name, wrong)
		}
	}
	fmt.Printf("colours    %7d screens, %d rows and %d letters compared, %d rows differ\n", screens, rows, cells, bad)
	for reason, n := range fine {
		fmt.Printf("           %7d rows differ as expected: %s\n", n, reason)
	}
	fmt.Printf("           %7d pictures are not drawn by Blood, see TESTS.md\n", left)
	if bad > 0 {
		return fmt.Errorf("the two apps do not look the same")
	}
	return nil
}

// notDrawn are the pictures of the Go app that the Blood app has no screen for, or one that
// says something else. TESTS.md has the same list.
var notDrawn = reasons(map[string]string{
	"you connect the VPN yourself, so it asks for no file and no password": "new-review-vpn new-vpn-file vpn vpn-dropped vpn-file vpn-first vpn-password vpn-review",
	"the question of a step names the tool first":                          "plan-step",
	"it never works alone, so it has no brief and no limits for one":       "alone-old-brief auto away brief brief-allowed brief-goal brief-spend brief-time settings-away settings-away-here",
	"it has no firewall, so nothing is blocked and Burp only reads":        "job-blocked server-old-settings server-use settings-server-tools settings-servers settings-servers-reading step-call step-call-open work-servers",
})

func reasons(lists map[string]string) map[string]string {
	out := map[string]string{}
	for why, list := range lists {
		for _, name := range strings.Fields(list) {
			out[name] = why
		}
	}
	return out
}

// meant says why two rows with another text may also look different, or "".
func meant(name, theirs, ours string) string {
	switch {
	case theirs == ours:
		return ""
	case strings.Contains(theirs, "firewall") && (strings.Contains(ours, "none") || strings.Contains(ours, "not enforced")):
		return "there is no firewall, and that stands out"
	case name == "run-call" || name == "settings-hosts-empty":
		return "one text is a line longer than the other"
	}
	return ""
}

func namesIn(dir string) ([]string, error) {
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Name())
	}
	return out, nil
}

// A cell is a letter and how it looks.
type cell struct {
	letter        rune
	fg, bg, flags string
}

type screen struct {
	title string
	rows  [][]cell
}

func drawn(file string) ([]screen, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []screen
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if title, ok := strings.CutPrefix(line, "\x1d"); ok {
			out = append(out, screen{title: title})
			continue
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s does not begin with a screen", file)
		}
		var row []cell
		for _, run := range strings.Split(line, "\x1f") {
			if run == "" {
				continue
			}
			how, text, ok := strings.Cut(run, "\x1e")
			f := strings.Split(how, " ")
			if !ok || len(f) != 3 {
				return nil, fmt.Errorf("%s: a strange run %q", file, run)
			}
			for _, r := range text {
				row = append(row, seen(cell{r, f[0], f[1], f[2]}))
			}
		}
		for len(row) > 0 && row[len(row)-1] == (cell{letter: ' ', bg: "-"}) {
			row = row[:len(row)-1]
		}
		out[len(out)-1].rows = append(out[len(out)-1].rows, row)
	}
	return out, nil
}

// seen leaves out what nobody can see: the colour of the letters of a space, and that it
// is bold.
//
// Letters without a colour get that of the window. The cursor of the Go app is the white of
// the terminal, turned over, for which Blood writes the usual colour.
func seen(c cell) cell {
	if c.fg == "white" && c.flags == "r" {
		c.fg, c.bg, c.flags = c.bg, "c0c0c0", ""
	}
	if c.fg == "-" {
		c.fg = "f4f4f5"
	}
	if c.letter == ' ' && !strings.ContainsAny(c.flags, "rus") {
		c.fg, c.flags = "", ""
	}
	return c
}

func textOf(row []cell) string {
	var b strings.Builder
	for _, c := range row {
		b.WriteRune(c.letter)
	}
	return b.String()
}

// besides puts the rows with the same text beside each other, in their order, and then those
// between them. A longer text can move what is below it.
func besides(a, b [][]cell) (out [][2][]cell) {
	n, k := len(a), len(b)
	same := make([][]int, n+1)
	for i := range same {
		same[i] = make([]int, k+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := k - 1; j >= 0; j-- {
			if same[i][j] = max(same[i+1][j], same[i][j+1]); textOf(a[i]) == textOf(b[j]) {
				same[i][j] = max(same[i][j], same[i+1][j+1]+1)
			}
		}
	}
	for i, j := 0, 0; i < n && j < k; {
		switch {
		case textOf(a[i]) == textOf(b[j]):
			out = append(out, [2][]cell{a[i], b[j]})
			i, j = i+1, j+1
		case same[i+1][j] == same[i][j+1]: // both are between rows that are the same
			out = append(out, [2][]cell{a[i], b[j]})
			i, j = i+1, j+1
		case same[i+1][j] > same[i][j+1]:
			i++
		default:
			j++
		}
	}
	return out
}

// differs says where two rows do not look the same.
func differs(a, b []cell) string {
	if textOf(a) == textOf(b) {
		for i := range a {
			if a[i] != b[i] {
				return fmt.Sprintf("letter %d, %q, is %s in Go and %s in Blood\n    %s", i+1, a[i].letter, a[i].how(), b[i].how(), textOf(a))
			}
		}
		return ""
	}
	if x, y := order(a), order(b); x != y {
		return fmt.Sprintf("the looks are not the same\n    go    %s\n          %s\n    blood %s\n          %s", textOf(a), x, textOf(b), y)
	}
	return ""
}

func (c cell) how() string { return strings.Join([]string{c.fg, c.bg, c.flags}, " ") }

// order is how the words of a row look, one after the other.
func order(row []cell) string {
	var out []string
	for _, c := range row {
		if c.letter != ' ' && (len(out) == 0 || out[len(out)-1] != c.how()) {
			out = append(out, c.how())
		}
	}
	return strings.Join(out, ", ")
}
