package runner

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// try prints "name=yes" if a command works, so that a missing line shows a test
// that did not run.
func try(name, command string) string {
	return fmt.Sprintf("if (%s) >/dev/null 2>&1; then echo %s=yes; else echo %s=no; fi; ", command, name, name)
}

func answers(t *testing.T, c *Client, id string, st Start) map[string]string {
	t.Helper()
	out, errs, end, err := run(c, id, st)
	if err != nil || end.Exit != 0 {
		t.Fatalf("%s: %+v, %v\n%s\n%s", id, end, err, out, errs)
	}
	got := map[string]string{}
	for line := range strings.Lines(out) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		got[name] = value
	}
	return got
}

func TestRootSandboxFiles(t *testing.T) {
	c, _ := asRoot(t)
	// Everyone on the computer may read and use these, and a tool still must not.
	var script string
	want := map[string]string{}
	for i, dir := range []string{"/run", "/tmp", "/var/tmp", "/home", "/srv", "/dev/shm"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		folder, err := os.MkdirTemp(dir, "rogue-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(folder) })
		if err := os.Chmod(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		file, socket := filepath.Join(folder, "notes"), filepath.Join(folder, "socket")
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		if err := os.Chmod(socket, 0o666); err != nil {
			t.Fatal(err)
		}
		script += try(fmt.Sprint("read", i), "cat "+file) + try(fmt.Sprint("socket", i), "test -e "+socket)
		want[fmt.Sprint("read", i)], want[fmt.Sprint("socket", i)] = "no", "no"
	}
	for name, command := range map[string]string{
		"docker": "test -e /var/run/docker.sock || test -e /run/docker.sock", "system": "ls /sys/class",
		"change_usr": "touch /usr/x", "change_etc": "touch /etc/x", "change_root": "touch /x", "mount": "mount -t tmpfs none $HOME",
		"disk": "ls /dev/sd* /dev/nvme* /dev/mem /dev/kmsg", "sudo": "sudo -n true", "first": "cat /proc/1/environ || kill -0 1",
	} {
		script += try(name, command)
		want[name] = "no"
	}
	for name, command := range map[string]string{
		"home": "touch $HOME/x && rm $HOME/x", "tmp": "touch /tmp/x", "null": "echo x > /dev/null", "random": "head -c1 /dev/urandom",
		"programs": "ls /usr/bin/env && cat /etc/passwd", "fd": "echo x | cat /dev/stdin", "python": "python3 -c 'import ssl, socket'",
	} {
		script += try(name, command)
		want[name] = "yes"
	}
	got := answers(t, c, "files", bash(script))
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
	// What one action leaves behind is not there for the next.
	out, _, _, err := run(c, "after", bash(`ls -A /tmp; ls -A $HOME; echo "$(ls -d /proc/[0-9]* | wc -l) processes"; ls /run`))
	if f := strings.Fields(out); err != nil || len(f) < 2 || f[1] != "processes" || f[0] > "5" || len(f[0]) != 1 {
		t.Errorf("the next tool sees %q, %v", out, err)
	} else if rest := strings.Join(f[2:], " "); rest != "names" && rest != "names systemd" { // only its own resolv.conf
		t.Errorf("the next tool sees %q in /run", rest)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func TestRootSandboxRights(t *testing.T) {
	c, _ := asRoot(t)
	const raw = "python3 -c 'import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW)'"
	script := `for x in CapEff CapPrm CapBnd CapAmb NoNewPrivs; do sed -n "s/^$x:[[:space:]]*/$x=/p" /proc/self/status; done; echo nmap=$NMAP_PRIVILEGED; ` + try("raw", raw)
	for _, on := range []bool{false, true} {
		st := bash(script)
		st.RawSockets = on
		got := answers(t, c, fmt.Sprint("raw-", on), st)
		caps, can, nmap := "0000000000000000", "no", ""
		if on {
			caps, can, nmap = "0000000000002000", "yes", "1"
		}
		for name, want := range map[string]string{"CapEff": caps, "CapPrm": caps, "CapBnd": caps, "CapAmb": caps, "NoNewPrivs": "1", "raw": can, "nmap": nmap} {
			if got[name] != want {
				t.Errorf("raw sockets %v: %s is %q, want %q", on, name, got[name], want)
			}
		}
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func TestRootSandboxEnds(t *testing.T) {
	c, _ := asRoot(t)
	for script, want := range map[string]int{"exit 3": 3, "kill -9 $$": -1, "sleep 100 & exit 0": 0} {
		began := time.Now()
		if _, _, end, err := run(c, fmt.Sprint("end", want+1), bash(script)); err != nil || end.Exit != want || end.Reason != Exited || time.Since(began) > 10*time.Second {
			t.Errorf("%s: %+v, %v", script, end, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// With the gateway, names go to the workspace's own name server.
func TestRootSandboxNames(t *testing.T) {
	c, _ := asRoot(t)
	if on, why := c.Gateway(); !on {
		t.Fatalf("no gateway: %s", why)
	}
	st := bash(`cat /etc/resolv.conf`)
	st.Unprotected = false
	out, _, _, err := run(c, "names", st)
	if err != nil || !strings.HasPrefix(out, "nameserver 198.19.") || strings.Count(out, "\n") != 1 {
		t.Errorf("%q, %v", out, err)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}
