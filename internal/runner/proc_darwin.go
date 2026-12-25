package runner

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func isolate(*syscall.SysProcAttr, bool) {}

// limitThread does nothing: a Mac has no way to stop a program from gaining
// rights. A tool's user has no account, so it cannot use sudo.
func limitThread() error { return nil }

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
