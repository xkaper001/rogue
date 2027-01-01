package main

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// madeUpSudo asks as sudo does, writes down what it saw, and starts nothing.
const madeUpSudo = `#!/bin/sh
case " $* " in *" -n "*) exit 1 ;; esac
env > "$SEEN/env"
printf '%s\n' "$*" > "$SEEN/args"
while [ $# -gt 0 ] && [ "$1" != -p ]; do shift; done
"$SUDO_ASKPASS" "$2" > "$SEEN/typed" || exit 1
echo "sudo: made up, so it starts nothing" >&2
exit 1
`

// The real program asks in its own box, in a real terminal. What is typed there
// reaches sudo through the helper, which is the same program again, and stays in
// no file, argument or environment, and not on the screen.
func TestPasswordBoxInATerminal(t *testing.T) {
	bin, programs, seen := buildRogue(t), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "sudo"), []byte(madeUpSudo), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEEN", seen)
	t.Setenv("PATH", programs+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := exec.Command(bin, "new", "practice", "--permission", "own_lab", "--target", "10.0.0.5", "--without-gateway").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s := openTerminal(t, bin, "practice")
	s.sees("TARGETS")
	s.press("\x0b") // Ctrl+K
	s.sees("Search or run a command")
	s.press("own com")
	s.press("\r")
	s.sees("Run a command")
	s.press("curl http://10.0.0.5/")
	s.press("\r")
	s.sees("in scope")
	s.press("\r")
	s.sees("sudo needs your password")
	secret := "Mellon" + "+friend+9"
	s.press(secret)
	s.press("\r")
	s.sees("Nothing was run.")
	s.sees("it starts nothing")
	s.press("\x03")
	s.ends()

	if got, err := os.ReadFile(filepath.Join(seen, "typed")); err != nil || string(got) != secret+"\n" {
		t.Errorf("sudo got %q, %v", got, err)
	}
	if strings.Contains(s.text(), secret) {
		t.Error("the password was on the screen")
	}
	files := 0
	for _, place := range []string{os.Getenv("ROGUE_HOME"), os.Getenv("ROGUE_WORKSPACES"), filepath.Join(seen, "env"), filepath.Join(seen, "args")} {
		if err := filepath.WalkDir(place, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(p)
			if files++; bytes.Contains(b, []byte(secret)) {
				t.Errorf("%s holds the password", p)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if files < 4 {
		t.Errorf("only %d files were looked at", files)
	}
}

// A helper that nobody waits for says nothing and fails, so that ssh and sudo take
// that for no answer.
func TestTheHelperAlone(t *testing.T) {
	bin := buildRogue(t)
	helper := filepath.Join(t.TempDir(), "rogue-askpass")
	if err := os.Symlink(bin, helper); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helper, "Password: ")
	cmd.Env = append(os.Environ(), "ROGUE_ASKPASS_SOCKET=/nowhere/ask", "ROGUE_ASKPASS_TOKEN=x")
	if out, err := cmd.CombinedOutput(); err == nil || len(out) != 0 {
		t.Errorf("%q, %v", out, err)
	}
}
