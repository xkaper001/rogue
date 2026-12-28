package hosts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

func TestMain(m *testing.M) {
	if askpass.Called() { // the helper is Rogue's own program, which here is this one
		if askpass.Help(os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	_ = os.Setenv("GORACE", "atexit_sleep_ms=0") // or each helper takes a second to end
	os.Exit(m.Run())
}

// right is a password nobody uses, in parts because every commit is searched for
// real ones.
func right() string { return "Tr0ub" + "4dor" + " & 3" }

// operator answers questions in turn, and writes them down.
type operator struct {
	answers []string
	asked   []askpass.Question
}

func (o *operator) terminal() *Terminal {
	return &Terminal{Ask: func(_ context.Context, q askpass.Question) (askpass.Secret, error) {
		o.asked = append(o.asked, q)
		if len(o.answers) == 0 {
			return nil, askpass.ErrCancelled
		}
		a := o.answers[0]
		o.answers = o.answers[1:]
		return askpass.Secret(a), nil
	}}
}

// put writes a program that comes first in the path.
func put(t *testing.T, name, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return dir
}

// known is a connection to a host whose key is confirmed.
func known(t *testing.T) *Conn {
	t.Helper()
	c := conn(t, Host{Name: "kali", User: "me"})
	if err := c.Confirm(Key{text: []byte("kali ssh-ed25519 AAAA\n")}); err != nil {
		t.Fatal(err)
	}
	return c
}

// asksFor plays an ssh that wants answers: the password, after what first says.
// It writes the environment it had to a file.
func asksFor(first string) string {
	return `
case "$*" in
  -V) echo 'OpenSSH_9.6p1, OpenSSL 3' >&2; exit 0 ;;
  *'-O check'*|*'-O exit'*) exit 1 ;;
  *BatchMode=yes*) [ "$SSH_ASKPASS_REQUIRE" = never ] || exit 9; echo 'me@kali: Permission denied (publickey,password).' >&2; exit 255 ;;
esac
[ "$SSH_ASKPASS_REQUIRE" = force ] || exit 9
env >"$(dirname "$0")/env"
` + first + `
for i in 1 2 3; do
  got=$("$SSH_ASKPASS" "me@kali's password: ")
  [ "$got" = "` + right() + `" ] && exit 0
  echo 'Permission denied, please try again.' >&2
done
echo 'me@kali: Permission denied (publickey,password).' >&2; exit 255`
}

func TestSigningInThroughTheBox(t *testing.T) {
	for name, test := range map[string]struct {
		answers []string
		err     error
		asked   int
	}{
		"right":            {[]string{right()}, nil, 1},
		"wrong then right": {[]string{"nope", right()}, nil, 2},
		"always wrong":     {[]string{"a1", "b2", "c3", "d4"}, ErrSignIn, 3},
		"cancelled":        {nil, askpass.ErrCancelled, 1},
		"wrong, cancelled": {[]string{"nope"}, askpass.ErrCancelled, 2},
	} {
		t.Run(name, func(t *testing.T) {
			log := fakeSSH(t, asksFor(""))
			o := &operator{answers: test.answers}
			if err := known(t).SignIn(ctx, o.terminal()); !errors.Is(err, test.err) || test.err == nil && err != nil {
				t.Errorf("%v", err)
			}
			if len(o.asked) != test.asked {
				t.Fatalf("%+v", o.asked)
			}
			for i, q := range o.asked {
				if q != (askpass.Question{Program: "ssh", Host: "kali", Why: "Rogue signs in to kali", Said: "me@kali's password: ", Again: i > 0}) {
					t.Errorf("%+v", q)
				}
			}
			for _, call := range log() {
				if strings.Contains(call, right()) {
					t.Errorf("the password is an argument: %q", call)
				}
				if call != "-V\n" && !slices.Contains(holdsAlways(t, call), "StrictHostKeyChecking=yes") {
					t.Errorf("ssh may accept another key: %q", call)
				}
			}
			dir := filepath.SplitList(os.Getenv("PATH"))[0]
			env, err := os.ReadFile(filepath.Join(dir, "env"))
			if err != nil || strings.Contains(string(env), right()) || !strings.Contains(string(env), "SSH_ASKPASS=/tmp/rogue-") {
				t.Errorf("%v: %s", err, env)
			}
		})
	}
}

func TestSigningInWithoutAPassword(t *testing.T) {
	log := fakeSSH(t, `case "$*" in *'-O '*) exit 1 ;; esac; exit 0`)
	o := &operator{}
	if err := known(t).SignIn(ctx, o.terminal()); err != nil || len(o.asked) > 0 {
		t.Errorf("%v, %v", err, o.asked)
	}
	for _, call := range log() {
		if !strings.Contains(call, "BatchMode=yes") {
			t.Errorf("ssh was allowed to ask: %q", call)
		}
	}
}

func TestOneSignInAsksSeveralThings(t *testing.T) {
	fakeSSH(t, asksFor(`
"$SSH_ASKPASS" "me@jump's password: " >/dev/null
"$SSH_ASKPASS" "Enter passphrase for key 'id': " >/dev/null
"$SSH_ASKPASS" "(me@kali) Verification code: " >/dev/null`))
	o := &operator{answers: []string{"for the jump host", "for the key", "123456", right()}}
	if err := known(t).SignIn(ctx, o.terminal()); err != nil {
		t.Error(err)
	}
	var said []string
	for _, q := range o.asked {
		if said = append(said, q.Said); q.Again {
			t.Errorf("%q is new", q.Said)
		}
	}
	if len(said) != 4 || said[0] != "me@jump's password: " || said[2] != "(me@kali) Verification code: " {
		t.Errorf("%q", said)
	}
}

func TestWhatOnlyTheTerminalCanDo(t *testing.T) {
	for name, script := range map[string]string{
		"an old ssh":               strings.Replace(asksFor(""), "OpenSSH_9.6p1", "OpenSSH_8.3p1", 1),
		"another ssh":              strings.Replace(asksFor(""), "OpenSSH_9.6p1", "SomeSSH 1", 1),
		"the key of a jump host":   asksFor(`"$SSH_ASKPASS" "Are you sure you want to continue connecting (yes/no/[fingerprint])? "; sleep 20`),
		"a permission of an agent": asksFor(`SSH_ASKPASS_PROMPT=confirm "$SSH_ASKPASS" "Allow use of key?"; sleep 20`),
	} {
		t.Run(name, func(t *testing.T) {
			fakeSSH(t, script)
			o := &operator{answers: []string{"yes"}}
			var only *askpass.TerminalError
			if err := known(t).SignIn(ctx, o.terminal()); !errors.As(err, &only) || len(o.asked) > 0 {
				t.Errorf("%v, %v", err, o.asked)
			}
		})
	}
}

func TestCancellingEndsSSHAndWhatItStarted(t *testing.T) {
	fakeSSH(t, asksFor(`sleep 30 & echo $! >"$(dirname "$0")/child"; "$SSH_ASKPASS" "password: "; sleep 30`))
	begin := time.Now()
	if err := known(t).SignIn(ctx, (&operator{}).terminal()); !errors.Is(err, askpass.ErrCancelled) {
		t.Errorf("%v", err)
	}
	if d := time.Since(begin); d > 10*time.Second {
		t.Errorf("it took %s", d)
	}
	child, err := os.ReadFile(filepath.Join(filepath.SplitList(os.Getenv("PATH"))[0], "child"))
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if !running(strings.TrimSpace(string(child))) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("what ssh started still runs")
}

func TestReadingAKeyBehindAJumpHost(t *testing.T) {
	key := madeUpKey(t)
	jump := `
case "$*" in -V) echo 'OpenSSH_9.6p1' >&2; exit 0 ;; *ControlPersist*) exec 3>&2 2>/dev/null ;; *) exec 3>&2 ;; esac
case "$SSH_ASKPASS_REQUIRE" in force) got=$("$SSH_ASKPASS" "me@jump's password: ") ;; *) got= ;; esac
if [ "$got" != "` + right() + `" ]; then echo 'me@jump: Permission denied (password).' >&2; exit 255; fi
exec 2>&3
` + answering(key)
	fakeSSH(t, jump)
	c := conn(t, Host{Name: "kali"})
	if _, err := c.ReadKey(ctx, nil); !errors.Is(err, ErrSignIn) {
		t.Errorf("%v", err)
	}
	o := &operator{answers: []string{right(), right()}}
	k, err := c.ReadKey(ctx, o.terminal())
	if err != nil || k.Known || len(o.asked) != 2 {
		t.Fatalf("%+v, %v, %+v", k, err, o.asked)
	}
	if err := c.Confirm(k); err != nil {
		t.Fatal(err)
	}
	// Nothing was compared, so it must not count as confirmed.
	o = &operator{answers: []string{right(), "wrong"}}
	if k, err := c.ReadKey(ctx, o.terminal()); err == nil || k.Known {
		t.Errorf("%+v, %v", k, err)
	}
	o = &operator{answers: []string{right()}}
	if _, err := c.ReadKey(ctx, o.terminal()); !errors.Is(err, askpass.ErrCancelled) {
		t.Errorf("%v", err)
	}
	fakeSSH(t, answering(key))
	c.ssh = filepath.Join(filepath.SplitList(os.Getenv("PATH"))[0], "ssh")
	o = &operator{}
	if k, err := c.ReadKey(ctx, o.terminal()); err != nil || !k.Known || len(o.asked) > 0 {
		t.Errorf("%+v, %v, %+v", k, err, o.asked)
	}
}

// With a shared connection, ssh says nothing about a jump host that refuses.
func TestSigningInBehindAJumpHost(t *testing.T) {
	fakeSSH(t, strings.Replace(asksFor(""), "echo 'me@kali: Permission denied (publickey,password).' >&2; exit 255 ;;", "exit 255 ;;", 1))
	o := &operator{answers: []string{right()}}
	if err := known(t).SignIn(ctx, o.terminal()); err != nil || len(o.asked) != 1 {
		t.Errorf("%v, %+v", err, o.asked)
	}
}

// A password that is also a word in what ssh says must not hide the problem.
func TestAPasswordThatSSHAlsoSays(t *testing.T) {
	fakeSSH(t, asksFor(""))
	o := &operator{answers: []string{"password", "denied", "e"}}
	if err := known(t).SignIn(ctx, o.terminal()); !errors.Is(err, ErrSignIn) || strings.Contains(err.Error(), "publickey") {
		t.Errorf("%v", err)
	}
}

func running(pid string) bool {
	return !slices.Contains([]string{"", "Z"}, state(pid))
}

// ssh is killed, or crashes, while its helper still waits for the operator.
func TestSSHThatEndsWhileItAsks(t *testing.T) {
	fakeSSH(t, asksFor(`"$SSH_ASKPASS" "password: " >/dev/null & 
while [ ! -e "$(dirname "$0")/open" ]; do sleep 0.05; done
kill -KILL $$`))
	c := known(t)
	open := filepath.Join(filepath.Dir(c.ssh), "open")
	gone := false
	waits := &Terminal{Ask: func(ctx context.Context, _ askpass.Question) (askpass.Secret, error) {
		if err := os.WriteFile(open, nil, 0o600); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		gone = true
		return nil, ctx.Err()
	}}
	err := c.SignIn(ctx, waits)
	if !errors.Is(err, errSilent) || errors.Is(err, context.Canceled) || !gone {
		t.Errorf("%v, the question ended: %v", err, gone)
	}
	// Reading the key says the same, and nothing about files of Rogue.
	if _, err := c.ReadKey(ctx, waits); !errors.Is(err, errSilent) || strings.Contains(err.Error(), "/seen") {
		t.Errorf("%v", err)
	}
}
