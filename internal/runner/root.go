package runner

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
)

// The folder survives a restart of the computer, so output is not lost.
const rootParent, rootPrefix = "/var/tmp", "rogue-runner-"

func makeRoot() (root string, unlock func(), err error) {
	root, err = os.MkdirTemp(rootParent, rootPrefix)
	if err != nil {
		return "", nil, err
	}
	lock, err := lockRoot(root)
	if err != nil {
		return "", nil, err
	}
	// Others may pass through, to reach their home, but not look around.
	if err := os.Chmod(root, 0o711); err != nil {
		return "", nil, err
	}
	return root, func() { _ = lock.Close() }, nil
}

func lockRoot(root string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(root, "lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// removeLeftovers cleans up after runners that were stopped by force. Anyone can
// write in the parent folder, so it only touches folders that root made.
func removeLeftovers() {
	found, _ := filepath.Glob(filepath.Join(rootParent, rootPrefix+"*"))
	for _, dir := range found {
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || time.Since(fi.ModTime()) < time.Minute {
			continue // a new one may not have its lock yet
		}
		lock, err := lockRoot(dir)
		if err != nil {
			continue // still in use
		}
		users, _ := os.ReadDir(dir)
		for _, u := range users {
			if uid, err := strconv.ParseUint(u.Name(), 10, 32); err == nil {
				killUser(uint32(uid))
			}
		}
		_ = os.RemoveAll(dir)
		_ = lock.Close()
	}
}

// startWatcher starts a second process that outlives the runner. It holds the
// other end of a pipe. When the runner is gone, however that happened, the
// watcher ends every tool the runner started.
func startWatcher() (io.Writer, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, "runner", "watch")
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(out, make([]byte, 1)); err != nil {
		return nil, errors.New("the watcher did not start")
	}
	go func() { _ = cmd.Wait() }()
	return in, nil
}

// gatewayLine starts the line that tells the watcher about the gateway. The
// other lines are user IDs.
const gatewayLine = "gateway "

// Watch is the watcher. It must run as root.
func Watch(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("the watcher is started by the runner")
	}
	if _, err := out.Write([]byte{'\n'}); err != nil {
		return err
	}
	var users []uint32
	gatewayName := ""
	for lines := bufio.NewScanner(in); lines.Scan(); {
		if uid, err := strconv.ParseUint(lines.Text(), 10, 32); err == nil {
			users = append(users, uint32(uid))
		} else if name, ok := strings.CutPrefix(lines.Text(), gatewayLine); ok {
			gatewayName = name
		}
	}
	for _, uid := range users {
		killUser(uid)
	}
	if gatewayName == "" {
		return nil
	}
	// Puts back the host's settings if the runner could not.
	return gateway.Tidy(gatewayName)
}
