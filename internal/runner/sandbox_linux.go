package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// A tool runs in a sandbox: its own processes, and a file system that holds only
// the computer's programs, read-only, and the tool's own home.
//
//	runner ──▶ first process ──▶ tool
//	           root, sets up     its own user, no rights
//
// The first process is this program again. When it ends, the kernel ends every
// other process in the sandbox.

// order is what the first process gets, through a pipe: arguments would show
// credentials to everyone on the computer.
type order struct {
	Path  string   `json:"path"`
	Argv  []string `json:"argv"`
	Env   []string `json:"env"`
	Home  string   `json:"home"`
	Stage string   `json:"stage"` // an empty folder to build the file system on
	UID   uint32   `json:"uid"`
	Raw   bool     `json:"raw"`
	Names []byte   `json:"names"` // the tool's resolv.conf
	Tun   bool     `json:"tun"`   // it needs the VPN's network device
	Third bool     `json:"third"` // it gets one more open file, as number 3
	Self  bool     `json:"self"`  // it is this program, which the sandbox does not show
}

// word is what the first process says: that the tool started, or why not, and
// then how it ended.
type word struct {
	Problem string `json:"problem,omitempty"`
	Exit    int    `json:"exit"`
}

// sandboxed changes a command to run in a sandbox.
func sandboxed(cmd *exec.Cmd, o order) (*process, error) {
	if err := os.Mkdir(o.Stage, 0o700); err != nil {
		return nil, err
	}
	if o.Names == nil {
		o.Names, _ = os.ReadFile("/etc/resolv.conf") // without one there are no names either way
	}
	o.Path, o.Argv, o.Env = cmd.Path, cmd.Args, cmd.Env
	if o.Raw {
		o.Env = append(o.Env, "NMAP_PRIVILEGED=1") // nmap looks for root, not for the right it needs
	}
	text, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	orderOut, orderIn, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	saysOut, saysIn, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(err, orderOut.Close(), orderIn.Close())
	}
	first := &exec.Cmd{Path: "/proc/self/exe", Args: []string{"rogue", "runner", "sandbox"}, Env: []string{}, Dir: "/",
		ExtraFiles: []*os.File{orderOut, saysIn},
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL,
			Cloneflags: unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWIPC}}
	says := json.NewDecoder(saysOut)
	return &process{
		Cmd: first,
		begin: func() error {
			_ = orderOut.Close()
			_ = saysIn.Close()
			_, err := orderIn.Write(text)
			_ = orderIn.Close()
			var w word
			if err == nil {
				err = says.Decode(&w)
			}
			if err != nil {
				return fmt.Errorf("the sandbox did not start: %w", err)
			}
			if w.Problem != "" {
				return errors.New(w.Problem)
			}
			return nil
		},
		exit: func(error) int {
			var w word
			if says.Decode(&w) != nil {
				return -1 // it was stopped by force
			}
			return w.Exit
		},
		close: func() {
			for _, f := range []*os.File{orderOut, orderIn, saysOut, saysIn} {
				_ = f.Close()
			}
		},
	}, nil
}

// Sandbox is the main function of the first process.
func Sandbox() error {
	if os.Getpid() != 1 || os.Geteuid() != 0 {
		return errors.New("this is started by the runner")
	}
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	syscall.CloseOnExec(5) // if there is one
	says := json.NewEncoder(os.NewFile(4, "says"))
	pid, err := beginTool(os.NewFile(3, "order"))
	if err != nil {
		return says.Encode(word{Problem: err.Error()})
	}
	if err := says.Encode(word{}); err != nil {
		return err
	}
	// Whatever loses its parent becomes a child of this process.
	for {
		var ws syscall.WaitStatus
		got, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		} else if err != nil {
			return err
		}
		if got == pid && (ws.Exited() || ws.Signaled()) {
			return says.Encode(word{Exit: ws.ExitStatus()}) // -1 for a signal
		}
	}
}

func beginTool(in io.Reader) (pid int, err error) {
	var o order
	if err := json.NewDecoder(in).Decode(&o); err != nil {
		return 0, err
	}
	if !toolUser(o.UID) {
		return 0, errors.New("a tool must have a user of its own")
	}
	files := []uintptr{0, 1, 2}
	if o.Third {
		files = append(files, 5)
	}
	if o.Self {
		self, err := os.Open("/proc/self/exe")
		if err != nil {
			return 0, err
		}
		defer self.Close()
		o.Path, files = "/proc/self/fd/"+strconv.Itoa(len(files)), append(files, self.Fd())
	}
	if err := furnish(o); err != nil {
		return 0, fmt.Errorf("setting up the sandbox: %w", err)
	}
	// The limits are set on this thread, and pass to the tool.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := limitThread(); err != nil {
		return 0, err
	}
	attr := &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: o.UID, Gid: o.UID, Groups: []uint32{}}}
	for c := uintptr(0); ; c++ {
		if o.Raw && c == unix.CAP_NET_RAW {
			attr.AmbientCaps = []uintptr{c}
			continue
		}
		err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0)
		if errors.Is(err, unix.EINVAL) && c > unix.CAP_NET_RAW {
			break // past the last one this kernel has
		} else if err != nil {
			return 0, err
		}
	}
	return syscall.ForkExec(o.Path, o.Argv, &syscall.ProcAttr{Dir: o.Home, Env: o.Env, Files: files, Sys: attr})
}

// programs is what tools need of the computer. Anything not listed is missing,
// so nobody has to know every place that holds something private.
var programs = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/var/lib/gems"}

const quiet = unix.MS_NOSUID | unix.MS_NODEV

// furnish builds the tool's file system and moves into it.
func furnish(o order) error {
	// Nothing that is mounted here may show up outside.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	in := func(p string) string { return filepath.Join(o.Stage, p) }
	if err := unix.Mount("tmpfs", o.Stage, "tmpfs", quiet, "mode=755,size=1m"); err != nil {
		return err
	}
	for _, p := range programs {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(p)
			if err == nil {
				err = os.Symlink(to, in(p))
			}
			if err != nil {
				return err
			}
			continue
		}
		if err := show(p, in(p), unix.MOUNT_ATTR_RDONLY|unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	for _, m := range []struct{ kind, at, options string }{
		{"tmpfs", "/tmp", "mode=1777,size=256m"}, {"tmpfs", "/dev/shm", "mode=1777,size=64m"}, {"proc", "/proc", "hidepid=2"},
	} {
		if err := os.MkdirAll(in(m.at), 0o755); err != nil {
			return err
		}
		if err := unix.Mount(m.kind, in(m.at), m.kind, quiet, m.options); err != nil {
			return fmt.Errorf("%s: %w", m.at, err)
		}
	}
	devices := []string{"null", "zero", "full", "random", "urandom"}
	if o.Tun {
		if err := os.Mkdir(in("/dev/net"), 0o755); err != nil {
			return err
		}
		devices = append(devices, "net/tun")
	}
	for _, name := range devices {
		if err := os.WriteFile(in("/dev/"+name), nil, 0o600); err != nil {
			return err
		}
		if err := unix.Mount("/dev/"+name, in("/dev/"+name), "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("/dev/%s: %w", name, err)
		}
	}
	for name, to := range map[string]string{"/dev/fd": "/proc/self/fd", "/dev/stdin": "/proc/self/fd/0", "/dev/stdout": "/proc/self/fd/1", "/dev/stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(to, in(name)); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(in("/run"), 0o755); err != nil {
		return err
	}
	if err := nameFile(o.Names, in); err != nil {
		return fmt.Errorf("resolv.conf: %w", err)
	}
	// The home keeps its place, because arguments may name files in it. The
	// folders above it can be passed through, but not listed.
	if err := os.MkdirAll(in(filepath.Dir(o.Home)), 0o711); err != nil {
		return err
	}
	if err := show(o.Home, in(o.Home), unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV); err != nil {
		return fmt.Errorf("the home: %w", err)
	}
	// Swap the two file systems, and let go of the computer's own.
	if err := errors.Join(os.Chdir(o.Stage), unix.PivotRoot(".", "."), unix.Unmount(".", unix.MNT_DETACH), os.Chdir("/")); err != nil {
		return err
	}
	return unix.MountSetattr(unix.AT_FDCWD, "/", 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY})
}

// show makes a folder visible at another place, with everything mounted in it.
func show(from, to string, attrs uint64) error {
	if err := os.MkdirAll(to, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(from, to, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return err
	}
	return unix.MountSetattr(unix.AT_FDCWD, to, unix.AT_RECURSIVE, &unix.MountAttr{Attr_set: attrs})
}

// nameFile puts the tool's own resolv.conf where the computer has one. That is
// often a link into /run, which tools do not see.
func nameFile(text []byte, in func(string) string) error {
	at := "/etc/resolv.conf"
	for range 10 {
		dir, err := filepath.EvalSymlinks(filepath.Dir(at))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		at = filepath.Join(dir, filepath.Base(at))
		to, err := os.Readlink(at)
		if err != nil {
			break // not a link
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(dir, to)
		}
		at = to
	}
	own := in("/run/names")
	if err := os.WriteFile(own, text, 0o644); err != nil {
		return err
	}
	for _, p := range programs {
		if strings.HasPrefix(at, p+"/") {
			if _, err := os.Stat(at); errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return unix.Mount(own, in(at), "", unix.MS_BIND, "")
		}
	}
	if err := os.MkdirAll(in(filepath.Dir(at)), 0o755); err != nil {
		return err
	}
	return os.WriteFile(in(at), text, 0o644)
}
