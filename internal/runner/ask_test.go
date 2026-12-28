package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

// madeUp names the folder where a made-up runner writes down what it reads.
const madeUp = "ROGUE_TEST_RUNNER"

// madeUpRunner meets Rogue, and keeps everything that arrives until its input
// ends.
func madeUpRunner(dir string) int {
	f, err := os.Create(filepath.Join(dir, "input"))
	if err != nil {
		return 1
	}
	defer f.Close()
	l := newLink(io.TeeReader(os.Stdin, f), os.Stdout)
	if _, err := l.receive(); err != nil {
		return 1
	}
	if l.send(Message{Type: "hello", Version: Version}) != nil {
		return 1
	}
	for err == nil {
		_, err = l.receive()
	}
	return 0
}

// right is a password nobody uses, in parts because every commit is searched for
// real ones.
func right() string { return "open" + " sesame" + "!7" }

// fakeSudo puts a sudo first in the path. $prompt is what it must ask with, and
// start begins the command.
func fakeSudo(t *testing.T, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	t.Setenv(madeUp, dir)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	text := `#!/bin/sh
dir='` + dir + `'
printf '%s\n' "$@" >"$dir/args"; env >"$dir/env"
helper= ignore= prompt=
while [ "$1" != -- ]; do case $1 in -A) helper=1 ;; -k) ignore=1 ;; -p) prompt=$2; shift ;; *) exit 8 ;; esac; shift; done
shift
[ "$helper$ignore" = 11 ] || exit 8
start() { exec "$@"; }
` + script
	if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func asksThrice() string {
	return `
for i in 1 2 3; do
  got=$("$SUDO_ASKPASS" "$prompt") || { echo 'sudo: no password was provided' >&2; exit 1; }
  [ "$got" = "` + right() + `" ] && start "$@"
  echo 'Sorry, try again.' >&2
done
echo 'sudo: 3 incorrect password attempts' >&2; exit 1`
}

// answering gives these answers in turn, and then cancels.
func answering(asked *[]askpass.Question, answers ...string) context.Context {
	return askpass.With(ctx, func(_ context.Context, q askpass.Question) (askpass.Secret, error) {
		if *asked = append(*asked, q); len(answers) == 0 {
			return nil, askpass.ErrCancelled
		}
		a := answers[0]
		answers = answers[1:]
		return askpass.Secret(a), nil
	})
}

func TestStartingTheRunnerThroughTheBox(t *testing.T) {
	for name, test := range map[string]struct {
		script  string
		answers []string
		err     string
		asked   int
	}{
		"right":              {asksThrice(), []string{right()}, "", 1},
		"wrong then right":   {asksThrice(), []string{"nope", right()}, "", 2},
		"always wrong":       {asksThrice(), []string{"a1", "b2", "c3", "d4"}, "3 incorrect password attempts", 3},
		"cancelled":          {asksThrice(), nil, askpass.ErrCancelled.Error(), 1},
		"no password needed": {`start "$@"`, []string{right()}, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			dir := fakeSudo(t, test.script)
			var asked []askpass.Question
			c, err := Launch(answering(&asked, test.answers...))
			if test.err == "" && err != nil || test.err != "" && (err == nil || !strings.Contains(err.Error(), test.err)) {
				t.Fatalf("%v", err)
			}
			if err == nil {
				if err := c.Close(); err != nil {
					t.Error(err)
				}
			}
			if len(asked) != test.asked {
				t.Fatalf("%+v", asked)
			}
			for i, q := range asked {
				if q.Program != "sudo" || q.Host != "" || q.Why == "" || q.Said != "" || q.Again != (i > 0) {
					t.Errorf("%+v", q)
				}
			}
			input, readErr := os.ReadFile(filepath.Join(dir, "input"))
			if test.err == "" && !strings.Contains(string(input), `"hello"`) || test.err != "" && !errors.Is(readErr, os.ErrNotExist) {
				t.Errorf("the runner read %q, %v", input, readErr)
			}
			for _, name := range []string{"input", "args", "env"} {
				if b, _ := os.ReadFile(filepath.Join(dir, name)); strings.Contains(string(b), right()) {
					t.Errorf("%s holds the password", name)
				}
			}
		})
	}
}

func TestSudoHereThatWantsATerminal(t *testing.T) {
	fakeSudo(t, `echo 'sudo: sorry, you must have a tty to run sudo' >&2; exit 1`)
	var asked []askpass.Question
	var only *askpass.TerminalError
	if _, err := Launch(answering(&asked)); !errors.As(err, &only) || len(asked) > 0 {
		t.Errorf("%v, %v", err, asked)
	}
}

func TestClosingRogueWhileSudoAsks(t *testing.T) {
	fakeSudo(t, asksThrice())
	run, stop := context.WithCancel(ctx)
	open := askpass.With(run, func(ctx context.Context, _ askpass.Question) (askpass.Secret, error) {
		stop()
		<-ctx.Done()
		return nil, ctx.Err()
	})
	begin := time.Now()
	if _, err := Launch(open); !errors.Is(err, context.Canceled) || time.Since(begin) > giveUp+5*time.Second {
		t.Errorf("%v after %s", err, time.Since(begin))
	}
}

func TestSudoThatEndsWhileItAsks(t *testing.T) {
	fakeSudo(t, `"$SUDO_ASKPASS" "$prompt" & sleep 0.3; echo 'sudo: timed out reading password' >&2; kill $!; exit 1`)
	closed := make(chan struct{})
	_, err := Launch(askpass.With(ctx, func(ctx context.Context, _ askpass.Question) (askpass.Secret, error) {
		<-ctx.Done()
		close(closed)
		return nil, ctx.Err()
	}))
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("%v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the question stays open")
	}
}
