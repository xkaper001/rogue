package hosts

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/runner"
)

// Where the runner lives on a tools host. Only root can change what is there,
// and it is always started by its full path.
const (
	runnerDir  = "/opt/rogue"
	runnerPath = runnerDir + "/rogue"
)

// Report is what Rogue finds out about a host before it is used. Looking changes
// nothing there.
type Report struct {
	System    string // Linux
	Kernel    string
	Arch      string // as Go names it, or empty if Rogue has no runner for it
	User      string
	Root      bool // signed in as root, so sudo is not needed
	Sudo      bool // sudo is installed
	NoPass    bool // sudo asks for no password
	Tools     []string
	Address   string // the address the host uses towards other networks
	Encrypted string // yes, no or unknown
	Installed string // the SHA-256 of the runner that is there, or empty
	Messages  int    // the version of the messages it speaks
}

const lookScript = `
say() { printf 'rogue:%s=%s\n' "$1" "$2"; }
say system "$(uname -s)"
say kernel "$(uname -r)"
say arch "$(uname -m)"
say user "$(id -un)"
say uid "$(id -u)"
if command -v sudo >/dev/null 2>&1; then
  say sudo yes
  if sudo -k -n true >/dev/null 2>&1; then say nopass yes; fi
fi
dirs=$1; shift
for tool; do
  for d in $(printf %s "$dirs" | tr : ' '); do
    if [ -x "$d/$tool" ]; then say tool "$tool"; break; fi
  done
done
say address "$(ip route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -n 1)"
disk=$(findmnt -no SOURCE / 2>/dev/null)
kinds=$(lsblk -nso TYPE "${disk%%[*}" 2>/dev/null)
case $kinds in
  *crypt*) say encrypted yes ;;
  *disk*) say encrypted no ;;
esac
if [ -r /opt/rogue/rogue ]; then
  say installed "$(sha256sum </opt/rogue/rogue | cut -c1-64)"
  say messages "$(/opt/rogue/rogue version --json 2>/dev/null | sed -n 's/.*"runner": *"\([0-9]*\)".*/\1/p')"
fi
exit 0
`

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_.:+-]{0,100}$`)

// Look finds out what a host is and has. It needs the shared connection.
func (c *Conn) Look(ctx context.Context) (Report, error) {
	names, folders := runner.ToolNames()
	out, err := c.script(ctx, nil, lookScript, append([]string{strings.Join(folders, ":")}, names...)...)
	if err != nil {
		return Report{}, err
	}
	return readReport(out, names), nil
}

// readReport trusts nothing: the host may be hostile, and its shell may print
// lines of its own.
func readReport(out string, names []string) Report {
	r := Report{Encrypted: "unknown"}
	for line := range strings.Lines(out) {
		line, ok := strings.CutPrefix(strings.TrimSpace(line), "rogue:")
		name, value, full := strings.Cut(line, "=")
		if !ok || !full || !plainWord.MatchString(value) {
			continue
		}
		switch name {
		case "system":
			r.System = value
		case "kernel":
			r.Kernel = value
		case "arch":
			r.Arch = map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[value]
		case "user":
			r.User = value
		case "uid":
			r.Root = value == "0"
		case "sudo":
			r.Sudo = value == "yes"
		case "nopass":
			r.NoPass = value == "yes"
		case "tool":
			if slices.Contains(names, value) && !slices.Contains(r.Tools, value) {
				r.Tools = append(r.Tools, value)
			}
		case "address":
			r.Address = value
		case "encrypted":
			if value == "yes" || value == "no" {
				r.Encrypted = value
			}
		case "installed":
			r.Installed = value
		case "messages":
			r.Messages, _ = strconv.Atoi(value)
		}
	}
	return r
}

// Problem says why a host cannot be used, or nothing.
func (r Report) Problem() string {
	switch {
	case r.System != "Linux":
		return "A tools host needs Linux. This one runs " + cmp.Or(r.System, "something else") + "."
	case r.Arch == "":
		return "Rogue has no runner for this kind of processor."
	case !newEnough(r.Kernel):
		return "Its Linux is too old for the firewall. It needs version 5.12 or newer, and this is " + cmp.Or(r.Kernel, "unknown") + "."
	case !r.Root && !r.Sudo:
		return "Rogue starts each tool as its own user, which needs sudo, and this host has none."
	}
	return ""
}

// newEnough: the sandbox makes folders read-only in a way Linux has since 5.12.
func newEnough(kernel string) bool {
	parts := strings.SplitN(kernel, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	return err1 == nil && err2 == nil && (major > 5 || major == 5 && minor >= 12)
}

// Program is the runner for one kind of processor, as a file beside Rogue.
type Program struct{ Path, SHA256 string }

// FindProgram finds the runner for a host.
func FindProgram(arch string) (Program, error) {
	self, err := os.Executable()
	if err != nil {
		return Program{}, err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return Program{}, err
	}
	return programIn(filepath.Dir(self), arch)
}

func programIn(dir, arch string) (Program, error) {
	name := "rogue-linux-" + arch
	p := filepath.Join(dir, name)
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return Program{}, fmt.Errorf("the runner for this host is missing: there is no %s beside Rogue. scripts/runners.sh builds it", name)
	} else if err != nil {
		return Program{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Program{}, err
	}
	return Program{p, hex.EncodeToString(h.Sum(nil))}, nil
}

// What has to happen before a host can run tools.
type Need int

// The needs.
const (
	Nothing    Need = iota
	Install         // there is no runner
	MayUpdate       // it works, but it is not the one that came with this Rogue
	MustUpdate      // it does not understand this Rogue
)

// Needs compares the runner on the host with the one beside Rogue.
func (r Report) Needs(p Program) Need {
	switch {
	case r.Installed == "":
		return Install
	case r.Messages != runner.Version:
		return MustUpdate
	case r.Installed != p.SHA256:
		return MayUpdate
	}
	return Nothing
}

// The file is checked where only root can change it. Before that, another
// program of the same user could still swap it.
const installScript = `
set -eu
umask 022
from=$1 want=$2
closed() {
  if [ "$(stat -c %u "$1")" != 0 ] || [ -L "$1" ] || [ -n "$(find "$1" -maxdepth 0 -perm /022)" ]; then
    echo "$1 can be changed by others than root, so Rogue does not put its runner there" >&2
    exit 1
  fi
}
closed /
[ -e /opt ] || mkdir -m 755 /opt
closed /opt
# With -m, because an access list on /opt can make new folders open to others.
[ -e /opt/rogue ] || [ -L /opt/rogue ] || mkdir -m 755 /opt/rogue
closed /opt/rogue
new=$(mktemp /opt/rogue/.new-XXXXXX)
trap 'rm -f "$new"' EXIT
cat <"$from" >"$new"
if [ "$(sha256sum <"$new" | cut -c1-64)" != "$want" ]; then
  echo "the runner that arrived is not the one that was sent" >&2
  exit 1
fi
chown 0:0 "$new"
chmod 755 "$new"
mv -fT "$new" /opt/rogue/rogue
rm -f "$from"
`

var sentTo = regexp.MustCompile(`(?m)^rogue:sent=(/[A-Za-z0-9_./-]+)$`)

// Install copies the runner to the host, after the operator agreed. sudo may ask
// for a password.
func (c *Conn) Install(ctx context.Context, t *Terminal, p Program) error {
	f, err := os.Open(p.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	out, err := c.script(ctx, io.TeeReader(f, h), `umask 077; f=$(mktemp /tmp/rogue-XXXXXXXX) && cat >"$f" && echo && echo "rogue:sent=$f"`)
	if err != nil {
		return fmt.Errorf("copying the runner: %w", err)
	}
	at := sentTo.FindStringSubmatch(strings.ReplaceAll(out, "\r", ""))
	if at == nil {
		return errors.New("copying the runner did not work")
	}
	defer func() { // it is still there if anything below said no
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = c.script(ctx, nil, `rm -f "$1"`, at[1])
	}()
	if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return errors.New("the runner beside Rogue changed while it was being copied")
	}
	return c.asRoot(ctx, t, "Rogue puts its runner in "+runnerDir, "sh", "-c", installScript, "rogue", at[1], p.SHA256)
}

// Start makes sure that the runner of a workspace is up. Where sudo needs a
// password, it asks each time a runner starts.
func (c *Conn) Start(ctx context.Context, t *Terminal, workspace string) error {
	return c.asRoot(ctx, t, "Rogue starts each tool as its own user", runnerPath, "runner", "start", workspace)
}

// asRoot runs a command with sudo, or as it is when signed in as root.
func (c *Conn) asRoot(ctx context.Context, t *Terminal, why string, args ...string) error {
	line := quote(args...)
	if ask := t.box(); ask != nil {
		return c.sudoAsking(ctx, ask, why, line)
	}
	as := `if [ "$(id -u)" = 0 ]; then exec ` + line + `; else exec sudo -p ` + quote(why+" on "+c.Host.Name+", which needs your password there: ") + ` -- ` + line + `; fi`
	cmd := c.command(ctx, t != nil, quote("sh", "-c", as))
	if t == nil {
		return errors.New("sudo may ask for your password, so this needs a terminal")
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = t.In, t.Out, t.Err
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() != 255 {
			return errors.New("the tools host could not do that. What it said is in the terminal")
		}
		return fmt.Errorf("%w: the connection broke", ErrUnreachable)
	}
	return nil
}

// Dial reaches the runner of a workspace, for runner.Join. It can sign in again
// only if that needs no password.
func (c *Conn) Dial(workspace string) func(context.Context) (runner.Wire, error) {
	return func(ctx context.Context) (runner.Wire, error) {
		if err := c.SignIn(ctx, nil); err != nil {
			return runner.Wire{}, err
		}
		// Not ctx, which is only for connecting.
		cmd := c.command(context.Background(), false, quote(runnerPath, "runner", "connect", workspace))
		in, err := cmd.StdinPipe()
		if err != nil {
			return runner.Wire{}, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return runner.Wire{}, err
		}
		if err := cmd.Start(); err != nil {
			return runner.Wire{}, err
		}
		ended := make(chan struct{})
		var once bool
		return runner.Wire{From: out, To: in, Close: func() error {
			if once {
				return nil
			}
			once = true
			_ = in.Close()
			go func() { _ = cmd.Wait(); close(ended) }()
			select {
			case <-ended:
			case <-time.After(time.Second):
				_ = cmd.Process.Kill()
				<-ended
			}
			return nil
		}}, nil
	}
}

// StopCommand is what stops everything on the host, from any computer that can
// sign in there.
func (c *Conn) StopCommand() string { return StopCommand(c.Host) }

// StopCommand is the emergency stop for a host.
func StopCommand(h Host) string {
	to := h.Name
	if h.User != "" {
		to = h.User + "@" + h.Name
	}
	return "ssh " + to + " " + runnerPath + " runner stop --all"
}
