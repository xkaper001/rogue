package askpass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if Called() { // the helper is Rogue's own program, which here is this one
		if err := Help(os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	_ = os.Setenv("GORACE", "atexit_sleep_ms=0") // or each helper takes a second to end
	os.Exit(m.Run())
}

// made is a password nobody uses, in parts because every commit is searched for
// real ones.
func made() string { return "correct" + " horse " + "9" }

func desk(t *testing.T, ask Ask) *Desk {
	t.Helper()
	d, err := Open(context.Background(), Question{Program: "ssh", Host: "kali", Why: "to sign in"}, ask)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// call starts the helper as ssh does.
func call(d *Desk, said string, env ...string) (string, error) {
	cmd := exec.Command(d.helper(), said)
	cmd.Env = append(d.Env("SSH_ASKPASS"), env...)
	out, err := cmd.Output()
	return string(out), err
}

func TestTheHelperPassesOnAQuestionAndAnAnswer(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), strings.Repeat("a long name/", 12))) // as on a Mac
	var got []Question
	d := desk(t, func(_ context.Context, q Question) (Secret, error) {
		got = append(got, q)
		return Secret(made()), nil
	})
	if n := len(d.ln.Addr().String()); n > 100 {
		t.Errorf("the path of the socket has %d letters", n)
	}
	if st, err := os.Stat(d.dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("%v, %v", st.Mode(), err)
	}
	for _, said := range []string{"key: ", "me@kali's password: ", "me@kali's password: "} {
		if out, err := call(d, said); err != nil || out != made()+"\n" {
			t.Errorf("%q, %v", out, err)
		}
	}
	if d.Clean("one\nit said "+made()+"!\ntwo") != "one\n"+hiddenLine+"two" {
		t.Error("what was typed is not taken out")
	}
	if err := d.Close(); err != nil {
		t.Error(err)
	}
	want := []Question{{"ssh", "kali", "to sign in", "key: ", false, false}, {"ssh", "kali", "to sign in", "me@kali's password: ", false, false}, {"ssh", "kali", "to sign in", "me@kali's password: ", true, false}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%+v", got)
	}
	if _, err := os.Stat(d.dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("the folder is still there")
	}
	if len(d.list) != 0 {
		t.Error("what was typed is still there")
	}
}

func TestWithoutTheTokenNobodyIsAsked(t *testing.T) {
	d := desk(t, func(context.Context, Question) (Secret, error) {
		t.Error("the operator was asked")
		return Secret("x"), nil
	})
	defer d.Close()
	other := desk(t, d.ask)
	defer other.Close()
	for _, token := range []string{"", strings.Repeat("0", 2*tokenSize), other.token, d.token[:10]} {
		if s, err := fetch(d.ln.Addr().String(), token, wantsAnswer, strings.Repeat("password", 20)); err == nil {
			t.Errorf("%q got %d bytes", token, len(s))
		}
	}
	if d.ctx.Err() != nil {
		t.Error("a stranger could end the attempt")
	}
}

func TestACancelledQuestion(t *testing.T) {
	asked := 0
	d := desk(t, func(context.Context, Question) (Secret, error) { asked++; return nil, ErrCancelled })
	for range 2 { // the second time nobody is asked
		if out, err := call(d, "password: "); err == nil || out != "" {
			t.Errorf("%q, %v", out, err)
		}
	}
	if d.Context().Err() == nil {
		t.Error("the program that asked is not told to end")
	}
	if err := d.Close(); !errors.Is(err, ErrCancelled) || asked != 1 {
		t.Errorf("%v, asked %d times", err, asked)
	}
}

func TestQuestionsThatOnlyTheTerminalMayAsk(t *testing.T) {
	for said, hint := range map[string]string{
		"The authenticity of host 'jump (192.0.2.1)' can't be established.\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ": "",
		"Allow shared connection to kali? ": "confirm",
	} {
		d := desk(t, func(context.Context, Question) (Secret, error) {
			t.Error("the operator was asked")
			return Secret("yes"), nil
		})
		if out, err := call(d, said, "SSH_ASKPASS_PROMPT="+hint); err == nil || out != "" {
			t.Errorf("%q, %v", out, err)
		}
		var only *TerminalError
		if err := d.Close(); !errors.As(err, &only) {
			t.Errorf("%v", err)
		}
	}
}

func TestAQuestionEndsWithWhoeverAsked(t *testing.T) {
	open, closed := make(chan Question), make(chan struct{})
	d := desk(t, func(ctx context.Context, q Question) (Secret, error) {
		open <- q
		<-ctx.Done()
		closed <- struct{}{}
		return nil, ctx.Err()
	})
	// ssh says that a key wants to be touched, and ends the helper after that.
	cmd := exec.Command(d.helper(), "Confirm user presence")
	cmd.Env = append(d.Env("SSH_ASKPASS"), "SSH_ASKPASS_PROMPT=none")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if q := <-open; !q.Notice {
		t.Errorf("%+v", q)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	<-closed
	if d.Context().Err() != nil {
		t.Error("the attempt ended with a notice")
	}
	// The program itself ends.
	go func() { _, _ = call(d, "password: ") }()
	<-open
	go func() { <-closed }()
	done := make(chan error, 1)
	go func() { done <- d.Close() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the question stays open")
	}
}

func TestAnswersThatWouldNotArrive(t *testing.T) {
	if err := (Secret(strings.Repeat("a", Longest))).Check(); err != nil {
		t.Error(err)
	}
	for _, s := range []string{strings.Repeat("a", Longest+1), "a\nb", "a\r", "a\x00b"} {
		if Secret(s).Check() == nil {
			t.Errorf("%q was accepted", s[:min(len(s), 10)])
		}
	}
	long := strings.Repeat("a", Longest)
	d := desk(t, func(context.Context, Question) (Secret, error) { return Secret(long), nil })
	defer d.Close()
	if out, err := call(d, strings.Repeat("p", 3*mostSaid)); err != nil || out != long+"\n" {
		t.Errorf("%d bytes, %v", len(out), err)
	}
}

func TestASecretNeverPrintsItself(t *testing.T) {
	s := Secret(made())
	q := struct{ Inside any }{&Given{list: []Secret{s}}}
	j, _ := json.Marshal(map[string]any{"a": s})
	text := fmt.Sprintf("%v %+v %#v %s %q %x %d", s, s, s, s, s, s, s) + fmt.Sprintf("%+v %#v", q.Inside, []Secret{s}) + string(j) + fmt.Errorf("x: %s", s).Error()
	if strings.Contains(text, made()) || strings.Contains(text, fmt.Sprintf("%x", []byte(made()))) || !strings.Contains(text, hidden) {
		t.Errorf("%s", text)
	}
	kept := s
	s.Wipe()
	if !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Error("it is still there")
	}
}

func TestOnlyAContextFromTheOperatorCanAsk(t *testing.T) {
	ctx := context.Background()
	if From(ctx) != nil {
		t.Error("anybody can ask")
	}
	if From(With(ctx, func(context.Context, Question) (Secret, error) { return nil, nil })) == nil {
		t.Error("nobody can ask")
	}
}

func TestTheLastWordsOfAProgram(t *testing.T) {
	if got := Last("one\n\n two \r\nthree\nfour\n"); got != "two / three / four" {
		t.Errorf("%q", got)
	}
	if got := Last(strings.Repeat("ü", 5000)); len(got) > 410 {
		t.Errorf("%d bytes", len(got))
	}
}

// ssh can end while its helper still waits. That is no reason of the operator, so
// the desk leaves it to ssh to say what happened.
func TestClosingWhileAQuestionIsOpen(t *testing.T) {
	open := make(chan struct{})
	d := desk(t, func(ctx context.Context, _ Question) (Secret, error) {
		close(open)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { _, err := call(d, "password: "); done <- err }()
	<-open
	if err := d.Close(); err != nil {
		t.Errorf("%v", err)
	}
	if err := <-done; err == nil {
		t.Error("the helper got an answer")
	}
}
