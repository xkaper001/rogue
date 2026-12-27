package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// passed are the only variables a server's program gets. Rogue's own may hold
// keys, so nothing else is passed on.
var passed = []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR"}

const (
	quietly  = 2 * time.Second // for a program to end by itself, and again after it was asked
	mostSaid = 1 << 10
)

// CheckCommand finds the program of a command. There is no shell: each word is
// one argument, exactly as it is.
func CheckCommand(words []string) error {
	if len(words) == 0 || strings.TrimSpace(words[0]) == "" {
		return errors.New("type the program and its arguments")
	}
	for _, w := range words {
		if strings.ContainsAny(w, "\x00\n\r") {
			return errors.New("a command has no line breaks")
		}
	}
	if _, err := exec.LookPath(words[0]); err != nil {
		return fmt.Errorf("there is no program %q on this computer", words[0])
	}
	return nil
}

// program is a server that Rogue started. It has its own process group, so that
// what it starts ends with it.
type program struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	said *tail
	done chan struct{} // closed once it has ended
	once sync.Once
}

func start(ctx context.Context, words []string) (*Session, error) {
	if err := CheckCommand(words); err != nil {
		return nil, err
	}
	p := &program{cmd: exec.Command(words[0], words[1:]...), said: &tail{}, done: make(chan struct{})}
	p.cmd.Env = []string{}
	for _, name := range passed {
		if v, ok := os.LookupEnv(name); ok {
			p.cmd.Env = append(p.cmd.Env, name+"="+v)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		p.cmd.Dir = home // not where Rogue happens to be, which may be a workspace
	}
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	p.cmd.Stderr = p.said
	p.cmd.WaitDelay = quietly
	var err error
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	// Not StdoutPipe: Wait would close it while the last answer is still read.
	out, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	p.cmd.Stdout = w
	err = p.cmd.Start()
	_ = w.Close()
	if err != nil {
		_ = out.Close()
		return nil, fmt.Errorf("the program could not start: %w", err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	m := &meter{}
	m.renew()
	stop := func() {
		p.end()
		_ = out.Close()
	}
	s, err := open(ctx, &sdk.IOTransport{Reader: metered{out, m}, Writer: p.in, MaxLineLength: mostOne}, m, stop)
	if err != nil {
		if last := p.said.last(); last != "" && ctx.Err() == nil {
			return nil, fmt.Errorf("%w. The program said: %s", err, last)
		}
		return nil, err
	}
	return s, nil
}

// end asks the program to stop, and then makes it and everything it started.
func (p *program) end() {
	p.once.Do(func() {
		_ = p.in.Close()
		group := -p.cmd.Process.Pid
		select {
		case <-p.done:
		case <-time.After(quietly):
			_ = syscall.Kill(group, syscall.SIGTERM)
			select {
			case <-p.done:
			case <-time.After(quietly):
			}
		}
		_ = syscall.Kill(group, syscall.SIGKILL)
		<-p.done
	})
}

// tail keeps the end of what a program says beside its answers.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if more := len(t.b) - mostSaid; more > 0 {
		t.b = append([]byte(nil), t.b[more:]...)
	}
	return len(p), nil
}

func (t *tail) last() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(t.b)), "\n")
	return cut(lines[len(lines)-1], 200)
}
