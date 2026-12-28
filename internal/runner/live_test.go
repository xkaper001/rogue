package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/proxy"
	"github.com/xkaper001/rogue/internal/runner/gateway"
)

// These tests start and stop real programs. They run only on the throwaway
// machines that check every push, never on a person's own computer.
func live(t *testing.T, root bool) {
	t.Helper()
	if os.Getenv("ROGUE_LIVE_TESTS") != "1" || os.Getenv("CI") != "true" {
		t.Skip("runs only in the automatic checks")
	}
	if (os.Geteuid() == 0) != root {
		t.Skip("runs as another user in the automatic checks")
	}
}

func TestMain(m *testing.M) {
	if askpass.Called() { // sudo starts this program as its helper
		if askpass.Help(os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if dir := os.Getenv(madeUp); dir != "" && len(os.Args) == 2 && os.Args[1] == "runner" {
		os.Exit(madeUpRunner(dir))
	}
	// The runner starts its watcher from its own program, which here is this one.
	if len(os.Args) >= 3 && os.Args[1] == "runner" {
		var err error
		switch os.Args[2] {
		case "watch":
			err = Watch(os.Stdin, os.Stdout)
		case "names":
			err = gateway.NamesProcess(os.Args[3], os.Args[4])
		case "sandbox":
			err = Sandbox()
		case "proxy":
			err = proxy.Help(os.Stdin, os.Stdout, proxy.FromHere)
		case "serve":
			err = Serve(os.Stdin, os.Stdout)
		case "start":
			err = Begin(os.Args[3])
		case "stay":
			err = Stay(os.Args[3], os.Args[4])
		case "connect":
			err = Connect(os.Args[3], os.Stdin, os.Stdout)
		case "stop":
			err = StopAll(os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	_ = os.Setenv("GORACE", "atexit_sleep_ms=0") // or each helper takes a second to end
	os.Exit(m.Run())
}

// sameUser runs tools as the current user, to test everything but the user.
func sameUser(t *testing.T, change func(*server)) *Client {
	t.Helper()
	live(t, false)
	s := &server{root: filepath.Join(t.TempDir(), "r"), path: []string{"/bin", "/usr/bin"}, nobody: true, limit: maxOutput, uid: firstUID}
	if err := os.Mkdir(s.root, 0o700); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(s)
	}
	toServer, fromClient := io.Pipe()
	toClient, fromServer := io.Pipe()
	s.link = newLink(toServer, fromServer)
	served := make(chan error, 1)
	go func() {
		served <- s.serve()
		_ = fromServer.Close()
	}()
	c, err := connect(ctx, toClient, fromClient, func() error { return errors.Join(fromClient.Close(), <-served) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(s.root); !errors.Is(err, os.ErrNotExist) {
			t.Error("the runner left its folder behind")
		}
	})
	return c
}

func run(c *Client, id string, st Start) (stdout, stderr string, end End, err error) {
	var a, b bytes.Buffer
	end, err = c.Run(ctx, id, st, &a, &b, nil)
	return a.String(), b.String(), end, err
}

func gone(t *testing.T, pid int) {
	t.Helper()
	if pid <= 1 {
		t.Errorf("no process ID: %d", pid)
		return
	}
	for range 200 {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("process %d is still running", pid)
}

// firstLine starts an action and hands over the first line it prints.
func firstLine(c *Client, ctx context.Context, id string, st Start) (line string, wait func() (End, error)) {
	r, w := io.Pipe()
	type result struct {
		end End
		err error
	}
	done := make(chan result, 1)
	go func() {
		end, err := c.Run(ctx, id, st, w, io.Discard, nil)
		_ = w.Close()
		done <- result{end, err}
	}()
	buf := make([]byte, 200)
	n, _ := r.Read(buf)
	go func() { _, _ = io.Copy(io.Discard, r) }()
	return strings.TrimSpace(string(buf[:n])), func() (End, error) { got := <-done; return got.end, got.err }
}

func TestLiveRunCollectsEverything(t *testing.T) {
	c := sameUser(t, nil)
	t.Setenv("ROGUE_SECRET", "hunter2")
	st := bash(`echo out; echo err >&2; cat words.txt; pwd; env | cut -d= -f1 | tr '\n' ' '; cat; exit 3`)
	st.Files = map[string][]byte{"words.txt": []byte("admin\n")}
	st.Env = map[string]string{"TOKEN": "x"}
	out, errOut, end, err := run(c, "a-1", st)
	lines := strings.Split(out, "\n")
	if err != nil || end.Exit != 3 || end.Reason != Exited || errOut != "err\n" || len(lines) < 4 {
		t.Fatalf("%q %q %+v %v", out, errOut, end, err)
	}
	if lines[0] != "out" || lines[1] != "admin" || filepath.Base(lines[2]) != "home" {
		t.Errorf("%q", out)
	}
	for name := range strings.FieldsSeq(lines[3]) {
		switch name {
		case "HOME", "LANG", "PATH", "PWD", "SHLVL", "TERM", "TMPDIR", "TOKEN", "_", "__CF_USER_TEXT_ENCODING":
		default:
			t.Errorf("the tool can see %s", name)
		}
	}
	var again bytes.Buffer
	if err := c.Fetch(ctx, "a-1", Stdout, end.Output[Stdout], &again); err != nil || again.String() != out {
		t.Errorf("fetched %q, %v", again.String(), err)
	}
	if err := c.Delete("a-1"); err != nil {
		t.Error(err)
	}
	if _, _, _, err := run(c, "a-1", bash(`true`)); err == nil {
		t.Error("the same action ran twice")
	}
}

func TestLiveLargeOutput(t *testing.T) {
	c := sameUser(t, nil)
	out, _, end, err := run(c, "big", bash(`head -c 5000000 /dev/zero`))
	if err != nil || len(out) != 5000000 {
		t.Errorf("%d bytes, %+v, %v", len(out), end, err)
	}
	c = sameUser(t, func(s *server) { s.limit = 100_000 })
	out, _, end, err = run(c, "yes", bash(`yes`))
	if err != nil || end.Reason != TooMuch || len(out) == 0 || len(out) > 100_000 {
		t.Errorf("%d bytes, %+v, %v", len(out), end, err)
	}
}

func TestLiveCancelStopsTheWholeTree(t *testing.T) {
	c := sameUser(t, nil)
	for id, script := range map[string]string{
		"polite":   `sleep 100 & echo $!; wait`,
		"stubborn": `trap '' TERM; (while :; do sleep 0.1; done) & echo $!; while :; do sleep 0.1; done`,
	} {
		ctx, cancel := context.WithCancel(ctx)
		line, wait := firstLine(c, ctx, id, bash(script))
		cancel()
		if end, err := wait(); err != nil || end.Reason != Cancelled {
			t.Errorf("%s: %+v, %v", id, end, err)
		}
		pid, _ := strconv.Atoi(line)
		gone(t, pid)
	}
	out, _, end, err := run(c, "left", bash(`sleep 100 >/dev/null 2>&1 & echo $!`))
	if err != nil || end.Reason != Exited || end.Exit != 0 {
		t.Errorf("%+v, %v", end, err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(out))
	gone(t, pid)
}

func TestLiveTimeLimits(t *testing.T) {
	c := sameUser(t, nil)
	for _, id := range []string{"length", "clock"} {
		st := bash(`echo partial; sleep 100`)
		if id == "length" {
			st.TimeLimit = time.Second
		} else {
			st.EndsAt = time.Now().Add(time.Second)
		}
		if out, _, end, err := run(c, id, st); err != nil || end.Reason != TimedOut || out != "partial\n" {
			t.Errorf("%s: %q %+v %v", id, out, end, err)
		}
	}
}

// asRoot starts the real runner as a separate process, as sudo would.
func asRoot(t *testing.T) (*Client, *exec.Cmd) {
	t.Helper()
	live(t, true)
	cmd := exec.Command(os.Args[0], "runner", "serve")
	cmd.Stderr = os.Stderr
	in, err1 := cmd.StdinPipe()
	out, err2 := cmd.StdoutPipe()
	if err := errors.Join(err1, err2, cmd.Start()); err != nil {
		t.Fatal(err)
	}
	c, err := connect(ctx, out, in, func() error { return errors.Join(in.Close(), cmd.Wait()) })
	if err != nil {
		t.Fatal(err)
	}
	return c, cmd
}

func TestRootEachToolIsItsOwnUser(t *testing.T) {
	c, _ := asRoot(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := bash(`id -u; id -G; cat words.txt; echo x > mine && echo wrote; cat ` + secret + `; ls ../..; ls ..; echo x > ../stdout; echo x > ../new; sudo -n true && echo root`)
	st.Files = map[string][]byte{"words.txt": []byte("admin\n")}
	users := map[string]bool{}
	for _, id := range []string{"one", "two"} {
		out, _, end, err := run(c, id, st)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if err != nil || len(lines) != 4 || lines[2] != "admin" || lines[3] != "wrote" {
			t.Errorf("%q %+v %v", out, end, err)
			continue
		}
		uid, _ := strconv.ParseUint(lines[0], 10, 32)
		if !toolUser(uint32(uid)) || users[lines[0]] {
			t.Errorf("ran as %s", lines[0])
		}
		users[lines[0]] = true
		if strings.Contains(" "+lines[1]+" ", " 0 ") {
			t.Errorf("groups: %s", lines[1])
		}
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// A tool that starts a session of its own leaves its process group, so only the
// user ID still finds it.
const escape = `python3 -c 'import os,time
pid = os.fork()
if pid: print(os.getuid(), flush=True); os._exit(0)
os.setsid(); os.close(1); os.close(2); time.sleep(100)'; `

// userGone waits until a tool's user runs nothing any more. In a sandbox the
// process IDs are its own, so a tool cannot say which ones to look for.
func userGone(t *testing.T, user string) {
	t.Helper()
	uid, err := strconv.ParseUint(user, 10, 32)
	if err != nil || !toolUser(uint32(uid)) {
		t.Errorf("no user of a tool: %q", user)
		return
	}
	var left []int
	for range 200 {
		if left, err = userProcesses(uint32(uid)); err == nil && len(left) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("still running: %v, %v", left, err)
}

func TestRootNothingEscapes(t *testing.T) {
	c, _ := asRoot(t)
	out, _, end, err := run(c, "exits", bash(escape))
	if err != nil {
		t.Fatalf("%+v, %v", end, err)
	}
	userGone(t, strings.TrimSpace(out))

	cancelled, cancel := context.WithCancel(ctx)
	line, wait := firstLine(c, cancelled, "cancelled", bash(escape+`sleep 100`))
	cancel()
	if end, err := wait(); err != nil || end.Reason != Cancelled {
		t.Errorf("%+v, %v", end, err)
	}
	userGone(t, line)
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func TestRootToolsEndWithTheRunner(t *testing.T) {
	c, cmd := asRoot(t)
	line, _ := firstLine(c, ctx, "x", bash(escape+`sleep 100`))
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	userGone(t, line) // the watcher did this

	c, _ = asRoot(t)
	line, _ = firstLine(c, ctx, "x", bash(escape+`sleep 100`))
	if err := c.Close(); err != nil { // as when Rogue closes
		t.Error(err)
	}
	userGone(t, line)
}
