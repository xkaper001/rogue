package runner

import (
	"errors"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// process is a tool that can be started.
type process struct {
	*exec.Cmd
	begin func() error         // finishes starting it
	exit  func(wait error) int // -1 if a signal ended it
	close func()
}

func plain(cmd *exec.Cmd) *process {
	return &process{Cmd: cmd, begin: func() error { return nil }, close: func() {}, exit: func(wait error) int {
		var exit *exec.ExitError
		if wait == nil {
			return 0
		} else if errors.As(wait, &exit) {
			return exit.ExitCode()
		}
		return -1
	}}
}

func (s *server) command(path, home string, uid uint32, st *Start) *exec.Cmd {
	cmd := &exec.Cmd{Path: path, Args: st.Argv, Dir: home, SysProcAttr: &syscall.SysProcAttr{}}
	cmd.Env = []string{"PATH=" + strings.Join(s.path, ":"), "HOME=" + home, "TMPDIR=" + home, "LANG=C.UTF-8", "TERM=dumb"}
	for name, value := range st.Env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	if !s.nobody {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}
	}
	// A session of its own: no terminal to read from, and Ctrl-C in Rogue's
	// terminal does not reach it.
	cmd.SysProcAttr.Setsid = true
	isolate(cmd.SysProcAttr, st.RawSockets && !s.nobody)
	return cmd
}

// toolUser reports whether a user ID is one the runner hands out. Nothing that
// belongs to anyone else is ever signalled.
func toolUser(uid uint32) bool { return uid >= firstUID && uid <= lastUID }

// groupOf turns a process ID into the number that means its whole group. It
// refuses 0 and 1, which would mean the runner's own group, or every process.
func groupOf(pid int) (int, bool) { return -pid, pid > 1 }

// signal reaches every process of a tool.
func (s *server) signal(uid uint32, pid int, sig syscall.Signal) {
	if s.nobody {
		if group, ok := groupOf(pid); ok {
			_ = syscall.Kill(group, sig)
		}
		return
	}
	signalUser(uid, sig)
}

func (s *server) killAll(uid uint32, pid int) {
	if s.nobody {
		s.signal(uid, pid, syscall.SIGKILL)
		return
	}
	killUser(uid)
}

// signalUser signals every process of a tool user, and returns how many it found.
func signalUser(uid uint32, sig syscall.Signal) int {
	if !toolUser(uid) {
		return 0
	}
	pids, err := userProcesses(uid)
	if err != nil {
		return -1
	}
	for _, p := range pids {
		if p > 1 {
			_ = syscall.Kill(p, sig)
		}
	}
	return len(pids)
}

// killUser ends every process of a tool user. Each round first freezes what it
// finds, so that a tool cannot outrun it by starting copies of itself.
func killUser(uid uint32) {
	for range 200 {
		if signalUser(uid, syscall.SIGSTOP) == 0 {
			return
		}
		signalUser(uid, syscall.SIGKILL)
		time.Sleep(10 * time.Millisecond)
	}
}
