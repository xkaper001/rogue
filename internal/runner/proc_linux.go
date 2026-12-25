package runner

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func isolate(attr *syscall.SysProcAttr, rawSockets bool) {
	attr.Pdeathsig = syscall.SIGKILL
	if rawSockets {
		attr.AmbientCaps = []uintptr{unix.CAP_NET_RAW}
	}
}

// limitThread stops whatever this thread starts from gaining rights, for
// example through a program that always runs as root.
func limitThread() error { return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }

// userProcesses lists the live processes of a user.
func userProcesses(uid uint32) ([]int, error) {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if err := unix.Stat("/proc/"+name, &st); errors.Is(err, fs.ErrNotExist) || err != nil {
			continue
		}
		owner, zombie := status(name)
		if (st.Uid == uid || owner == uid) && !zombie {
			out = append(out, pid)
		}
	}
	return out, nil
}

// status reads the real user of a process, and whether it has already ended.
// The folder's own owner is not enough: it becomes root for some processes.
func status(pid string) (uid uint32, zombie bool) {
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return 0, true
	}
	for line := range strings.Lines(string(b)) {
		name, value, _ := strings.Cut(line, ":")
		f := strings.Fields(value)
		switch {
		case len(f) == 0:
		case name == "State":
			zombie = f[0] == "Z" || f[0] == "X"
		case name == "Uid":
			n, _ := strconv.ParseUint(f[0], 10, 32)
			uid = uint32(n)
		}
	}
	return uid, zombie
}
