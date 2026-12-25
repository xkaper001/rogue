package runner

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// caller is the user at the other end of a private socket.
func caller(c net.Conn) (uint32, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a private socket")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

// person is who started this through sudo, or root who needed no sudo.
func person() (uint32, error) {
	if os.Geteuid() != 0 {
		return 0, errors.New("the runner needs root, so that it can start each tool as another user")
	}
	text := os.Getenv("SUDO_UID")
	if text == "" {
		return uint32(os.Getuid()), nil
	}
	uid, err := strconv.ParseUint(text, 10, 32)
	return uint32(uid), err
}

// Begin makes sure that a workspace's runner is up, and returns once it answers.
// It runs through SSH and sudo, and the runner stays when both have ended.
func Begin(workspace string) error {
	uid, err := person()
	if err != nil {
		return err
	}
	if !workspaceID.MatchString(workspace) {
		return errors.New("that is not a workspace")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	cmd := &exec.Cmd{Path: "/proc/self/exe", Args: []string{"rogue", "runner", "stay", workspace, strconv.FormatUint(uint64(uid), 10)},
		Env: []string{}, Dir: "/", ExtraFiles: []*os.File{w}, SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	err = cmd.Start() // its input and output are /dev/null
	_ = w.Close()
	if err != nil {
		return err
	}
	said, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if text := strings.TrimSpace(string(said)); err == nil && text != ready {
		if text == "" {
			text = "it ended at once"
		}
		return errors.New("the runner did not start: " + text)
	}
	return err
}

const ready = "ready"

// Stay is the main function of a runner that stays. Begin runs it.
func Stay(workspace, user string) error {
	says := os.NewFile(3, "says")
	syscall.CloseOnExec(3)
	uid, err := strconv.ParseUint(user, 10, 32)
	if err == nil && (os.Geteuid() != 0 || says == nil || !workspaceID.MatchString(workspace)) {
		err = errors.New("this is started by the runner")
	}
	if err == nil {
		err = stayFor(workspace, uint32(uid), func() error {
			_, err := fmt.Fprintln(says, ready)
			return errors.Join(err, says.Close())
		})
	}
	if err != nil && says != nil {
		_, _ = fmt.Fprintln(says, err) // unread once it was ready
	}
	return err
}

func stayFor(workspace string, uid uint32, up func() error) error {
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT, syscall.SIGHUP, syscall.SIGPIPE, syscall.SIGTERM)
	defer signal.Stop(caught)
	root := filepath.Join(stayDir, strconv.FormatUint(uint64(uid), 10)+"-"+workspace)
	if err := errors.Join(os.MkdirAll(root, 0o711), os.Chmod(stayDir, 0o711), os.Chmod(root, 0o711)); err != nil {
		return err
	}
	socket := socketOf(uid, workspace)
	var lock *os.File
	for begin := time.Now(); ; time.Sleep(200 * time.Millisecond) {
		var err error
		if lock, err = lockRoot(root); err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Another one has the workspace. If it answers, that is enough. If not, it
		// is starting or about to end.
		if c, err := net.Dial("unix", socket); err == nil {
			_ = c.Close()
			return up()
		}
		if time.Since(begin) > 20*time.Second {
			return errors.New("an earlier runner of this workspace does not end")
		}
		if err := os.MkdirAll(root, 0o711); err != nil {
			return err
		}
	}
	defer lock.Close()
	// The earlier runner may have removed the folder just before it let go.
	if held, err := lock.Stat(); err != nil {
		return err
	} else if now, err := os.Stat(filepath.Join(root, "lock")); err != nil || !os.SameFile(held, now) {
		return errors.New("an earlier runner of this workspace was just ending. Try again")
	}
	watch, err := startWatcher()
	if err != nil {
		return fmt.Errorf("starting the watcher: %w", err)
	}
	first, err := randomUID()
	if err != nil {
		return err
	}
	s := &server{root: root, path: toolPath, watch: watch, uid: first, limit: maxOutput, workspace: workspace, quit: make(chan struct{})}
	if err := s.recall(); err != nil {
		return fmt.Errorf("reading what an earlier runner left: %w", err)
	}
	if err := s.openGate(); err != nil {
		return err
	}
	ln, err := listen(uid, workspace)
	if err != nil {
		if s.gate != nil {
			err = errors.Join(err, s.gate.Close())
		}
		return err
	}
	go func() {
		for sig := range caught {
			if sig == syscall.SIGTERM { // the host is shutting down
				s.quitting.Do(func() { close(s.quit) })
			}
		}
	}()
	if err := up(); err != nil {
		s.quitting.Do(func() { close(s.quit) })
	}
	return s.stay(ln, uid)
}

// listen makes a private socket. Anyone may knock, but only one user is let in.
func listen(uid uint32, name string) (net.Listener, error) {
	dir := userDir(uid)
	if err := errors.Join(os.MkdirAll(dir, 0o755), os.Chmod(socketDir, 0o755), os.Chmod(dir, 0o755)); err != nil {
		return nil, err
	}
	path := socketOf(uid, name)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		return nil, errors.Join(err, ln.Close())
	}
	return ln, nil
}

// answerStop lets the emergency stop reach a runner that belongs to one Rogue on
// this computer.
func (s *server) answerStop() (end func(), err error) {
	uid, err := person()
	if err != nil {
		return nil, err
	}
	ln, err := listen(uid, "here-"+strconv.Itoa(os.Getpid()))
	if err != nil {
		return nil, err
	}
	go s.accept(ln, uid)
	return func() { _ = ln.Close() }, nil
}
