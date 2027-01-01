package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// terminal is the real program in a real terminal, made by script(1).
type terminal struct {
	t    *testing.T
	cmd  *exec.Cmd
	keys io.WriteCloser
	mu   sync.Mutex
	out  strings.Builder
}

func (s *terminal) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.Write(p)
}

var codes = regexp.MustCompile(`\x1b\[[0-9;?<>=:]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>78]`)

func (s *terminal) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return codes.ReplaceAllString(s.out.String(), "")
}

func openTerminal(t *testing.T, bin string, args ...string) *terminal {
	t.Helper()
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("script is not installed")
	}
	line := `stty rows 40 cols 120; exec "$0" "$@"`
	argv := append([]string{"-q", "/dev/null", "sh", "-c", line, bin}, args...)
	if runtime.GOOS == "linux" {
		argv = []string{"-qec", "stty rows 40 cols 120; exec '" + bin + "' " + strings.Join(args, " "), "/dev/null"}
	}
	s := &terminal{t: t, cmd: exec.Command(script, argv...)}
	s.cmd.Env = append(os.Environ(), "TERM=xterm-256color", "ROGUE_NO_ANIM=1")
	s.cmd.Stdout, s.cmd.Stderr = s, s
	if s.keys, err = s.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.cmd.Process.Kill() })
	return s
}

func (s *terminal) sees(want string) {
	s.t.Helper()
	for end := time.Now().Add(30 * time.Second); !strings.Contains(s.text(), want); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			s.t.Fatalf("%q never appeared:\n%s", want, s.text())
		}
	}
}

func (s *terminal) press(keys string) {
	s.t.Helper()
	time.Sleep(500 * time.Millisecond) // questions ignore keys for a moment
	if _, err := io.WriteString(s.keys, keys); err != nil {
		s.t.Fatalf("%v\n%s", err, s.text())
	}
}

func (s *terminal) ends() {
	s.t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			s.t.Errorf("%v\n%s", err, s.text())
		}
	case <-time.After(20 * time.Second):
		s.t.Fatalf("it does not end:\n%s", s.text())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if raw := s.out.String(); strings.LastIndex(raw, "\x1b[?1049l") < strings.LastIndex(raw, "\x1b[?1049h") {
		s.t.Error("the terminal is not put back")
	}
}

func buildRogue(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "rogue")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Setenv("ROGUE_WORKSPACES", t.TempDir())
	t.Setenv("ROGUE_HOME", t.TempDir())
	return bin
}

// The screens open in a real terminal and give it back. No tool runs.
func TestScreensInATerminal(t *testing.T) {
	s := openTerminal(t, buildRogue(t))
	s.sees("press enter to begin setup")
	s.press("\x1b") // it can be skipped
	s.sees("No workspaces yet")
	s.press("n")
	s.sees("What should we call this?")
	s.press("\x03")
	s.ends()
}

// TestLiveScreens runs a tool from the screens, where sudo needs no password, so
// the screens stay and no box opens. It starts real programs as other users, so it runs only on the
// machines that check every push.
func TestLiveScreens(t *testing.T) {
	if os.Getenv("ROGUE_LIVE_TESTS") == "" || os.Getenv("CI") != "true" {
		t.Skip("starts real programs as other users, so it runs only in CI")
	}
	bin := buildRogue(t)
	hit := make(chan string, 10)
	me := ownAddress(t)
	listener, err := net.Listen("tcp", me+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- r.URL.Path
		_, _ = fmt.Fprint(w, "hello")
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()
	if out, err := exec.Command(bin, "new", "practice", "--permission", "own_lab", "--target", me, "--without-gateway").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	s := openTerminal(t, bin, "practice")
	s.sees("TARGETS")
	s.press("\x0b") // Ctrl+K
	s.sees("Search or run a command")
	s.press("own com")
	s.press("\r")
	s.sees("Run a command")
	s.press("curl -s " + srv.URL + "/from-the-screens")
	s.press("\r")
	s.sees("in scope")
	s.press("\r")
	select {
	case got := <-hit:
		if got != "/from-the-screens" {
			t.Errorf("asked for %s", got)
		}
	case <-time.After(40 * time.Second):
		t.Fatalf("the tool never started:\n%s", s.text())
	}
	s.sees("is done.")
	if strings.Contains(s.text(), "needs your password") {
		t.Errorf("a box for a password opened:\n%s", s.text())
	}
	s.press("\x03")
	s.ends()
	if out, err := exec.Command(bin, "open", "practice").CombinedOutput(); err != nil || !strings.Contains(string(out), "done: curl") {
		t.Errorf("%v\n%s", err, out)
	}
}
