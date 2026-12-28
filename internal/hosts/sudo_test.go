package hosts

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

// state is what ps says about a process, or empty if it is gone.
func state(pid string) string {
	out, _ := exec.Command("ps", "-o", "stat=", "-p", pid).Output()
	s := strings.TrimSpace(string(out))
	return s[:min(1, len(s))]
}

// someUser makes the tests see a user who is not root.
const someUser = "#!/bin/sh\nif [ \"$1\" = -u ]; then echo 1000; else echo me; fi\n"

// fakeSudo plays a tools host with this sudo. It returns the folder where the
// program writes down what it saw. $prompt is what sudo must ask with, and start
// begins the command.
func fakeSudo(t *testing.T, script string) (dir string) {
	t.Helper()
	fakeSSH(t, `case "$*" in *'-O '*) exit 1 ;; esac; `+lastArg)
	dir = put(t, "id", strings.TrimPrefix(someUser, "#!/bin/sh\n"))
	text := `#!/bin/sh
dir='` + dir + `'
printf '%s\n' "$@" >"$dir/args"; env >"$dir/env"
stdin= ignore= prompt=
while [ "$1" != -- ]; do case $1 in -S) stdin=1 ;; -k) ignore=1 ;; -p) prompt=$2; shift ;; *) echo "usage: sudo" >&2; exit 1 ;; esac; shift; done
shift
[ "$stdin$ignore" = 11 ] || exit 8
start() { exec "$@"; }
` + script
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// asksThrice is how sudo asks.
func asksThrice() string {
	return `
for i in 1 2 3; do
  printf %s "$prompt" >&2
  IFS= read -r got || { echo 'sudo: no password was provided' >&2; exit 1; }
  [ "$got" = "` + right() + `" ] && start "$@"
  echo 'Sorry, try again.' >&2
done
echo 'sudo: 3 incorrect password attempts' >&2; exit 1`
}

// reading is a command that keeps whatever is left in its input for a second.
func reading(dir string) []string {
	return []string{"sh", "-c", `echo ran >"$1/ran"; (cat >"$1/input") & sleep 0.7; kill $! 2>/dev/null; exit 0`, "x", dir}
}

func TestSudoOnAHost(t *testing.T) {
	for name, test := range map[string]struct {
		answers []string
		ran     bool
		err     string
		asked   int
	}{
		"right":            {[]string{right()}, true, "", 1},
		"wrong then right": {[]string{"nope", right()}, true, "", 2},
		"always wrong":     {[]string{"a1", "b2", "c3", "d4"}, false, "3 incorrect password attempts", 3},
		"cancelled":        {nil, false, askpass.ErrCancelled.Error(), 1},
	} {
		t.Run(name, func(t *testing.T) {
			dir := fakeSudo(t, asksThrice())
			o := &operator{answers: test.answers}
			err := conn(t, Host{Name: "kali"}).asRoot(ctx, o.terminal(), "Rogue starts your tools", reading(dir)...)
			if test.err == "" && err != nil || test.err != "" && (err == nil || !strings.Contains(err.Error(), test.err)) {
				t.Errorf("%v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "ran")); (err == nil) != test.ran {
				t.Errorf("started: %v", err)
			}
			if len(o.asked) != test.asked {
				t.Fatalf("%+v", o.asked)
			}
			for i, q := range o.asked {
				if q != (askpass.Question{Program: "sudo", Host: "kali", Why: "Rogue starts your tools", Again: i > 0}) {
					t.Errorf("%+v", q)
				}
			}
			for _, name := range []string{"input", "args", "env"} {
				b, _ := os.ReadFile(filepath.Join(dir, name))
				if strings.Contains(string(b), right()) || name == "input" && len(b) > 0 {
					t.Errorf("%s holds %q", name, b)
				}
			}
		})
	}
}

// The password must never reach what sudo starts, so where sudo asks nothing,
// nothing may be sent.
func TestSudoThatNeedsNoPassword(t *testing.T) {
	dir := fakeSudo(t, `start "$@"`)
	o := &operator{answers: []string{right()}}
	if err := conn(t, Host{Name: "kali"}).asRoot(ctx, o.terminal(), "why", reading(dir)...); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "input")); err != nil || len(b) > 0 || len(o.asked) > 0 {
		t.Errorf("%q, %v, %v", b, err, o.asked)
	}
}

func TestAProgramThatPrintsAnotherPrompt(t *testing.T) {
	dir := fakeSudo(t, `start "$@"`)
	o := &operator{answers: []string{right()}}
	args := []string{"sh", "-c", `printf 'Password: ' >&2; echo; printf 'rogue-AAAA: \n' >&2; exec "$@"`, "x"}
	if err := conn(t, Host{Name: "kali"}).asRoot(ctx, o.terminal(), "why", append(args, reading(dir)...)...); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "input")); len(b) > 0 || len(o.asked) > 0 {
		t.Errorf("%q, %v", b, o.asked)
	}
}

func TestSudoThatWantsATerminal(t *testing.T) {
	defer func(d time.Duration) { stuck = d }(stuck)
	stuck = 300 * time.Millisecond
	for name, script := range map[string]string{
		"requiretty":      `echo 'sudo: sorry, you must have a tty to run sudo' >&2; exit 1`,
		"another program": `echo 'usage: sudo -h' >&2; exit 1`,
		"another prompt":  `printf 'Verification code: ' >&2; sleep 30`,
	} {
		t.Run(name, func(t *testing.T) {
			dir, o := fakeSudo(t, script), &operator{answers: []string{right()}}
			var only *askpass.TerminalError
			if err := conn(t, Host{Name: "kali"}).asRoot(ctx, o.terminal(), "why", reading(dir)...); !errors.As(err, &only) || len(o.asked) > 0 {
				t.Errorf("%v, %v", err, o.asked)
			}
		})
	}
}

func TestTheConnectionEndsWhileSudoAsks(t *testing.T) {
	closed := make(chan struct{})
	dir := fakeSudo(t, `printf %s "$prompt" >&2; sleep 0.3; exit 255`)
	term := &Terminal{Ask: func(ctx context.Context, _ askpass.Question) (askpass.Secret, error) {
		<-ctx.Done()
		close(closed)
		return nil, ctx.Err()
	}}
	err := conn(t, Host{Name: "kali"}).asRoot(ctx, term, "why", reading(dir)...)
	if !errors.Is(err, ErrUnreachable) {
		t.Errorf("%v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the question stays open")
	}
}

func TestWhatAHostSaysIsCutAndCleaned(t *testing.T) {
	dir := fakeSudo(t, `
printf %s "$prompt" >&2; IFS= read -r got
echo "sudo: sorry"; echo "you typed $got" >&2
head -c 300000 /dev/zero | tr '\0' x >&2; echo >&2
exit 3`)
	o := &operator{answers: []string{right()}}
	err := conn(t, Host{Name: "kali"}).asRoot(ctx, o.terminal(), "why", reading(dir)...)
	if err == nil || strings.Contains(err.Error(), right()) || !strings.Contains(err.Error(), "[a line that held what you typed]") || len(err.Error()) > 600 {
		t.Errorf("%.700v", err)
	}
}
