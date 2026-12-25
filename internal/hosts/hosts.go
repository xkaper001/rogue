// Package hosts reaches tools hosts over SSH. It runs the computer's own ssh, so
// that the operator's settings, keys and jump hosts keep working, and it never
// changes any of their SSH files.
package hosts

import (
	"bytes"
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
	"strings"
	"syscall"
	"time"
)

// Host is a tools host as the operator named it.
type Host struct {
	Name string `json:"name"`           // an address, or a name from their SSH settings
	User string `json:"user,omitempty"` // empty means whatever those settings say
}

var (
	hostName = regexp.MustCompile(`^[A-Za-z0-9_\[:][A-Za-z0-9_.:\[\]-]{0,252}$`)
	userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)
)

// Check refuses a name that ssh could take for something else.
func (h Host) Check() error {
	if !hostName.MatchString(h.Name) {
		return errors.New("that is not the address of a computer, nor a name from your SSH settings")
	}
	if h.User != "" && !userName.MatchString(h.User) {
		return errors.New("that is not a user name")
	}
	return nil
}

// Terminal is where ssh and sudo may ask for a password. Rogue never sees it.
type Terminal struct {
	In       *os.File
	Out, Err io.Writer
}

// Conn reaches one tools host, through one shared connection of Rogue's own.
type Conn struct {
	Host Host
	ssh  string // the program
	pins string // the folder of confirmed host keys
	dir  string // private and short, for the shared connection
}

// Problems a caller tells apart.
var (
	ErrUnconfirmed = errors.New("nobody has confirmed the key of this host yet")
	ErrChangedKey  = errors.New("the key of this host has changed. Someone may be pretending to be it, or it was set up again")
	ErrSignIn      = errors.New("signing in did not work")
	ErrUnreachable = errors.New("the host cannot be reached")
)

// New prepares a connection. folder holds the keys the operator confirmed.
func New(h Host, folder string) (*Conn, error) {
	if err := h.Check(); err != nil {
		return nil, err
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return nil, errors.New("the program ssh is missing on this computer")
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, err
	}
	// The path of a socket may be only about 100 characters long, and ssh adds
	// some while it makes one. The usual temporary folder of a Mac is too long.
	dir, err := os.MkdirTemp("/tmp", "rogue-")
	if err != nil {
		return nil, err
	}
	return &Conn{Host: h, ssh: ssh, pins: folder, dir: dir}, nil
}

// Close ends the shared connection.
func (c *Conn) Close() error {
	if _, err := os.Stat(c.socket()); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, c.ssh, append(c.options(false), "-O", "exit", "--", c.Host.Name)...).Run()
	}
	return os.RemoveAll(c.dir)
}

func (c *Conn) socket() string { return filepath.Join(c.dir, "s") }

func (c *Conn) pin() string {
	sum := sha256.Sum256([]byte(c.Host.User + "@" + c.Host.Name))
	return filepath.Join(c.pins, hex.EncodeToString(sum[:8]))
}

// Confirmed reports whether the operator has confirmed the key of this host.
func (c *Conn) Confirmed() bool {
	_, err := os.Stat(c.pin())
	return err == nil
}

// always holds whatever the operator's own settings say. ssh uses the first
// value it sees, and these come first.
var always = []string{
	// A tools host that was broken into must not be able to sign in elsewhere as
	// the operator, or reach back into this computer.
	"ForwardAgent=no", "ForwardX11=no", "ForwardX11Trusted=no", "ClearAllForwardings=yes", "Tunnel=no", "GSSAPIDelegateCredentials=no",
	"PermitLocalCommand=no", "RemoteCommand=none",
	"UpdateHostKeys=no", // it would write to their files
	"ServerAliveInterval=15", "ServerAliveCountMax=3", "ConnectTimeout=20", "EscapeChar=none",
	"LogLevel=ERROR", // what went wrong is read from what ssh says
}

func (c *Conn) options(ask bool) []string {
	set := slices.Clone(always)
	set = append(set, "ControlPath="+c.socket(), "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile="+quoteOption(c.pin()))
	if !ask {
		set = append(set, "BatchMode=yes")
	}
	return c.with(set)
}

func (c *Conn) with(set []string) []string {
	var out []string
	for _, o := range set {
		out = append(out, "-o", o)
	}
	if c.Host.User != "" {
		out = append(out, "-l", c.Host.User)
	}
	return out
}

// quoteOption protects a path with spaces, and the % that ssh would replace.
func quoteOption(path string) string { return `"` + strings.ReplaceAll(path, "%", "%%") + `"` }

// Key is what a host showed to prove who it is.
type Key struct {
	Fingerprint string // SHA256:...
	Kind        string // ED25519 and so on
	Known       bool   // the operator's own SSH files already hold it
	Changed     bool   // it differs from what they, or Rogue, hold
	text        []byte // the line for a file of known hosts
}

// ReadKey asks the host for its key, without signing in. A jump host may ask for
// a password.
func (c *Conn) ReadKey(ctx context.Context, t *Terminal) (Key, error) {
	seen := filepath.Join(c.dir, "seen")
	_ = os.Remove(seen)
	ask := []string{"PreferredAuthentications=none", "ControlMaster=no", "ControlPath=none"}
	first := append(slices.Clone(always), ask...)
	first = append(first, "StrictHostKeyChecking=accept-new", "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile="+quoteOption(seen), "HashKnownHosts=no")
	said, _ := c.run(ctx, t, append(c.with(first), "--", c.Host.Name, "true")) // it always fails to sign in
	text, err := os.ReadFile(seen)
	if err != nil {
		return Key{}, explain(said, err)
	}
	k := Key{text: text}
	out, err := exec.CommandContext(ctx, "ssh-keygen", "-l", "-E", "sha256", "-f", seen).Output()
	if err != nil {
		return Key{}, fmt.Errorf("reading the key of the host: %w", err)
	}
	// 256 SHA256:abc... name (ED25519)
	line, _, _ := strings.Cut(string(out), "\n")
	f := strings.Fields(line)
	if len(f) < 3 || !strings.HasPrefix(f[1], "SHA256:") {
		return Key{}, errors.New("ssh-keygen did not show the key of the host")
	}
	k.Fingerprint, k.Kind = f[1], strings.Trim(f[len(f)-1], "()")

	// Then ssh compares it with what is confirmed: by Rogue, or by the operator's
	// own files if Rogue has nothing yet.
	second := append(slices.Clone(always), ask...)
	second = append(second, "StrictHostKeyChecking=yes")
	if c.Confirmed() {
		second = append(second, "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile="+quoteOption(c.pin()))
	}
	said, _ = c.run(ctx, t, append(c.with(second), "--", c.Host.Name, "true"))
	switch err := explain(said, nil); {
	case errors.Is(err, ErrChangedKey):
		k.Changed = true
	case errors.Is(err, ErrSignIn), err == nil:
		k.Known = true
	case !errors.Is(err, ErrUnconfirmed):
		return Key{}, err
	}
	return k, nil
}

// Confirm saves the key the operator said yes to. From then on Rogue accepts
// only that one.
func (c *Conn) Confirm(k Key) error {
	if len(k.text) == 0 {
		return errors.New("there is no key to confirm")
	}
	next := c.pin() + ".new"
	if err := os.WriteFile(next, k.text, 0o600); err != nil {
		return err
	}
	return os.Rename(next, c.pin())
}

// Forget removes what Rogue keeps about the host.
func (c *Conn) Forget() error {
	err := os.Remove(c.pin())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SignIn opens the shared connection, on which everything else travels. With a
// terminal, ssh may ask for a password or a passphrase.
func (c *Conn) SignIn(ctx context.Context, t *Terminal) error {
	if !c.Confirmed() {
		return ErrUnconfirmed
	}
	if c.Alive(ctx) {
		return nil
	}
	_ = os.Remove(c.socket())
	said, err := c.run(ctx, t, append(c.options(t != nil), "-o", "ControlMaster=yes", "-o", "ControlPersist=60", "--", c.Host.Name, "true"))
	if err != nil {
		return explain(said, err)
	}
	return nil
}

// Alive reports whether the shared connection is open.
func (c *Conn) Alive(ctx context.Context) bool {
	return exec.CommandContext(ctx, c.ssh, append(c.options(false), "-O", "check", "--", c.Host.Name)...).Run() == nil
}

// silent takes the terminal away from ssh, and from what it starts to pass a jump
// host. A question would land in the middle of the screens.
var silent = &syscall.SysProcAttr{Setsid: true}

// run starts ssh and returns what it said. It passes that on to the terminal
// too, because it may be a question.
func (c *Conn) run(ctx context.Context, t *Terminal, args []string) (said string, err error) {
	var errs bytes.Buffer
	cmd := exec.CommandContext(ctx, c.ssh, args...)
	// A shared connection that stays holds on to the output.
	cmd.WaitDelay = time.Second
	cmd.Stderr = &errs
	if t != nil {
		cmd.Stdin, cmd.Stdout = t.In, t.Out // ssh asks at the terminal itself, not here
	} else {
		cmd.SysProcAttr = silent
	}
	err = cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	return errs.String(), err
}

// explain turns what ssh says into one of the known problems.
func explain(said string, err error) error {
	last := ""
	for line := range strings.Lines(said) {
		if line = strings.TrimSpace(line); line != "" {
			last = line
		}
	}
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(said, p) })
	}
	switch {
	case has("HOST IDENTIFICATION HAS CHANGED"):
		return ErrChangedKey
	case has("Host key verification failed", "host key is known for"):
		return ErrUnconfirmed
	case has("Permission denied (", "Too many authentication failures", "No more authentication methods"):
		return fmt.Errorf("%w: %s", ErrSignIn, last)
	case has("Could not resolve hostname", "Connection refused", "timed out", "No route to host", "Network is unreachable", "Connection closed by", "Connection reset", "kex_exchange_identification"):
		return fmt.Errorf("%w: %s", ErrUnreachable, last)
	case err == nil && last == "":
		return nil
	}
	return fmt.Errorf("ssh: %s", cmp.Or(last, fmt.Sprint(err)))
}

// quote protects one argument from the shell of the tools host. ssh joins them
// all to one line, which that shell reads.
func quote(args ...string) string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}

// command prepares a command on the host, over the shared connection. Without
// one it can only sign in with a key, because nobody could type a password.
func (c *Conn) command(ctx context.Context, tty bool, remote string) *exec.Cmd {
	how, attr := "-T", silent
	if tty {
		how, attr = "-tt", nil
	}
	args := append(c.options(false), "-o", "ControlMaster=no", how, "--", c.Host.Name, remote)
	cmd := exec.CommandContext(ctx, c.ssh, args...)
	cmd.WaitDelay, cmd.SysProcAttr = time.Second, attr
	return cmd
}

// script runs a fixed script with the plain shell of the host. The arguments are
// $1 and so on.
func (c *Conn) script(ctx context.Context, in io.Reader, text string, args ...string) (string, error) {
	cmd := c.command(ctx, false, quote(append([]string{"sh", "-c", text, "rogue"}, args...)...))
	var out, errs bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, &limited{&out, 1 << 20}, &limited{&errs, 64 << 10}
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return "", explain(errs.String(), err)
	}
	return out.String(), nil
}

// limited keeps only the first part. A tools host may be hostile.
type limited struct {
	b    *bytes.Buffer
	most int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.most - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
