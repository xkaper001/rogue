package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// signedIn is the person who ran these tests through sudo, as on a tools host.
func signedIn(t *testing.T) *syscall.Credential {
	t.Helper()
	uid, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	if err != nil || uid == 0 {
		t.Fatal("run this through sudo")
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}
}

func freshWorkspace(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	ws := hex.EncodeToString(b)
	t.Cleanup(func() {
		root := filepath.Join(stayDir, os.Getenv("SUDO_UID")+"-"+ws)
		for range 200 {
			if _, err := os.Stat(root); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Errorf("%s was left behind", root)
	})
	return ws
}

func begin(t *testing.T, ws string) {
	t.Helper()
	if out, err := exec.Command(os.Args[0], "runner", "start", ws).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// asPerson joins the runner the way SSH would, without root.
func asPerson(t *testing.T, ws string) (*Client, error) {
	t.Helper()
	who := signedIn(t)
	c := newClient(ws)
	c.dial = func(context.Context) (*pipe, error) {
		cmd := exec.Command(os.Args[0], "runner", "connect", ws)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: who}
		in, err1 := cmd.StdinPipe()
		out, err2 := cmd.StdoutPipe()
		if err := errors.Join(err1, err2, cmd.Start()); err != nil {
			return nil, err
		}
		stop := func() error { _ = in.Close(); _ = cmd.Process.Kill(); return cmd.Wait() }
		if there, err := awaitMarker(out); err != nil || !there {
			_ = stop()
			return nil, errors.Join(errNone, err)
		}
		return newPipe(out, in, stop), nil
	}
	return c, c.join(ctx)
}

func TestRootARunnerThatStays(t *testing.T) {
	live(t, true)
	ws := freshWorkspace(t)
	if _, err := asPerson(t, ws); !errors.Is(err, errNone) {
		t.Fatalf("a runner was there before it was started: %v", err)
	}
	begin(t, ws)
	begin(t, ws) // again changes nothing
	c, err := asPerson(t, ws)
	if err != nil {
		t.Fatal(err)
	}
	st := bash(`id -u; echo first; sleep 6; echo last; ls /var/lib/rogue /run/rogue`)
	line, wait := firstLine(c, ctx, "a-1", st)
	if uid, _ := strconv.ParseUint(line, 10, 32); !toolUser(uint32(uid)) {
		t.Errorf("ran as %q", line)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if _, err := wait(); !errors.Is(err, ErrLeft) {
		t.Errorf("%v", err)
	}
	if c, err = asPerson(t, ws); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	end, err := c.Resume(ctx, "a-1", &out, &errs, nil)
	if err != nil || end.Reason != Exited || !strings.HasSuffix(out.String(), "first\nlast\n") || strings.Count(errs.String(), "\n") != 2 {
		t.Errorf("%+v, %v, %q, %q", end, err, out.String(), errs.String())
	}
	if err := c.Delete("a-1"); err != nil {
		t.Error(err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func TestRootTheEmergencyStop(t *testing.T) {
	live(t, true)
	one, two := freshWorkspace(t), freshWorkspace(t)
	begin(t, one)
	begin(t, two)
	here, _ := asRoot(t) // and a runner of this computer
	users, waits := []string{}, []func() (End, error){}
	var remote []*Client
	for _, ws := range []string{one, two} {
		c, err := asPerson(t, ws)
		if err != nil {
			t.Fatal(err)
		}
		remote = append(remote, c)
	}
	for _, c := range append(remote, here) {
		line, wait := firstLine(c, ctx, "a-1", bash(escape+`sleep 100`))
		users, waits = append(users, line), append(waits, wait)
	}
	cmd := exec.Command(os.Args[0], "runner", "stop", "--all")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: signedIn(t)}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Stopped every tool") {
		t.Errorf("%v: %s", err, out)
	}
	for i, wait := range waits {
		if end, err := wait(); err != nil || end.Reason != Stopped {
			t.Errorf("%+v, %v", end, err)
		}
		userGone(t, users[i])
	}
	for _, c := range append(remote, here) {
		if _, err := c.Run(ctx, "a-2", bash(`true`), io.Discard, io.Discard, nil); err == nil {
			t.Error("something started after the stop")
		}
		if err := errors.Join(c.Delete("a-1"), c.Close()); err != nil {
			t.Error(err)
		}
	}
}

func TestRootARunnerThatWasKilled(t *testing.T) {
	live(t, true)
	ws := freshWorkspace(t)
	begin(t, ws)
	c, err := asPerson(t, ws)
	if err != nil {
		t.Fatal(err)
	}
	c.gaps = []time.Duration{100 * time.Millisecond}
	user, wait := firstLine(c, ctx, "a-1", bash(escape+`echo half; sleep 100`))
	if out, err := exec.Command("pkill", "-KILL", "-f", "runner stay "+ws).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := wait(); !errors.Is(err, ErrGone) {
		t.Errorf("%v", err)
	}
	userGone(t, strings.Fields(user)[0])
	_ = c.Close()
	begin(t, ws)
	if c, err = asPerson(t, ws); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	end, err := c.Resume(ctx, "a-1", &out, io.Discard, nil)
	if err != nil || end.Reason != Interrupted || !strings.Contains(out.String(), "half") {
		t.Errorf("%+v, %v, %q", end, err, out.String())
	}
	if err := errors.Join(c.Delete("a-1"), c.Close()); err != nil {
		t.Error(err)
	}
}

// Another person on the same tools host gets nothing.
func TestRootSomeoneElse(t *testing.T) {
	live(t, true)
	ws := freshWorkspace(t)
	begin(t, ws)
	cmd := exec.Command("python3", "-c", `import socket,sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
try:
    s.sendall(b'{"type":"stop"}\n'); print(len(s.recv(100)))
except OSError: print(0)`, socketOf(signedIn(t).Uid, ws))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Errorf("%v: %s", err, out)
	}
	c, err := asPerson(t, ws)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}
