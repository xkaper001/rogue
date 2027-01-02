package ui

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// inEveryLook are the screens that are also drawn in every theme and with few colours.
// The Blood app has the same list in screens/cells_tests.blood.
var inEveryLook = []string{"home", "main", "plan-step", "run", "ai-models-search", "ai-models-uncensored", "settings-general", "settings-appearance", "settings-ai-service", "goal-flag", "evidence-json"}

// cells writes how every cell of a screen looks. compare/colours.sh makes picture end with it.
//
// Each screen begins with a line that names it. A row is a line of runs with \x1f between
// them, and a run is the colour of the letters, the colour behind them and its other
// looks, then \x1e and its text.
func (d *driver) cells(name string) {
	var out strings.Builder
	draw := func(look string) {
		for _, s := range sizes {
			d.size(s.w, s.h)
			out.WriteString("\x1d" + s.name + ", " + look + "\n")
			for _, row := range strings.Split(d.m.draw(), "\n") {
				out.WriteString(runs(d.t, row) + "\n")
			}
		}
	}
	before, few := d.m.look, d.m.few
	draw("as it is")
	if slices.Contains(inEveryLook, name) {
		for _, t := range Themes {
			d.m.look, d.m.few = newLook(t), false
			draw(t.Name)
			d.m.few = true
			draw(t.Name + " with few colours")
		}
	}
	d.m.look, d.m.few = before, few
	d.size(160, 45)
	if err := os.WriteFile(filepath.Join(os.Getenv("ROGUE_CELLS"), name), []byte(out.String()), 0o644); err != nil {
		d.t.Fatal(err)
	}
}

// runs reads the codes of a row.
func runs(t *testing.T, row string) string {
	fg, bg, flags := "-", "-", ""
	var out []string
	for i, part := range strings.Split(row, "\x1b[") {
		if i > 0 {
			codes, rest, ok := strings.Cut(part, "m")
			if !ok {
				t.Fatalf("a strange code in %q", part)
			}
			part = rest
			list := strings.Split(codes, ";")
			for j := 0; j < len(list); j++ {
				switch c := list[j]; c {
				case "", "0":
					fg, bg, flags = "-", "-", ""
				case "1", "3", "4", "7", "9":
					flags += map[string]string{"1": "b", "3": "i", "4": "u", "7": "r", "9": "s"}[c]
				case "22":
					flags = strings.ReplaceAll(flags, "b", "")
				case "23", "24", "27", "29":
					flags = strings.ReplaceAll(flags, map[string]string{"23": "i", "24": "u", "27": "r", "29": "s"}[c], "")
				case "39":
					fg = "-"
				case "49":
					bg = "-"
				case "30", "37": // the cursor of a field
					fg = map[string]string{"30": "black", "37": "white"}[c]
				case "38", "48":
					if j+4 >= len(list) || list[j+1] != "2" {
						t.Fatalf("a strange colour in %q", codes)
					}
					hex := ""
					for _, v := range list[j+2 : j+5] {
						n, _ := strconv.Atoi(v)
						hex += string("0123456789abcdef"[n>>4]) + string("0123456789abcdef"[n&15])
					}
					if j += 4; c == "38" {
						fg = hex
					} else {
						bg = hex
					}
				default:
					t.Fatalf("a strange look in %q", codes)
				}
			}
		}
		if part != "" {
			out = append(out, fg+" "+bg+" "+flags+"\x1e"+part)
		}
	}
	return strings.Join(out, "\x1f")
}
