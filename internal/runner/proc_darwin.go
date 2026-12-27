package runner

import (
	"errors"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func isolate(*syscall.SysProcAttr, bool) {}

// limitThread does nothing: a Mac has no way to stop a program from gaining
// rights. A tool's user has no account, so it cannot use sudo.
func limitThread() error { return nil }

// order is what a sandbox needs to know.
type order struct {
	Home, Stage string
	UID         uint32
	Raw         bool
	Names       []byte
	Self        bool
}

// sandboxed changes nothing on a Mac. The tool still has a user of its own.
func sandboxed(cmd *exec.Cmd, _ order) (*process, error) { return plain(cmd), nil }

// Sandbox needs Linux.
func Sandbox() error { return errors.New("the sandbox needs Linux") }

const zombie = 5 // SZOMB

// userProcesses lists the live processes of a user.
func userProcesses(uid uint32) ([]int, error) {
	var out []int
	for _, by := range []string{"kern.proc.uid", "kern.proc.ruid"} {
		all, err := unix.SysctlKinfoProcSlice(by, int(uid))
		if err != nil {
			return nil, err
		}
		for _, p := range all {
			if p.Proc.P_stat != zombie {
				out = append(out, int(p.Proc.P_pid))
			}
		}
	}
	return out, nil
}
