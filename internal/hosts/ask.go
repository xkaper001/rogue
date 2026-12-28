package hosts

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

// needsAnswer reports whether ssh may get further if it may ask. The key of the
// host itself is never asked about, but that of a jump host can be missing.
func needsAnswer(err error) bool {
	return errors.Is(err, ErrSignIn) || errors.Is(err, ErrUnconfirmed) || errors.Is(err, errSilent)
}

// stopped reports whether the questions ended a run, and not what ssh met.
func stopped(err error) bool {
	var terminal *askpass.TerminalError
	return errors.Is(err, askpass.ErrCancelled) || errors.As(err, &terminal) || errors.Is(err, context.Canceled)
}

// runAsking runs ssh with its questions going to Rogue's own box, and returns
// what it said.
func (c *Conn) runAsking(ctx context.Context, ask askpass.Ask, why string, args []string) (said words, err error) {
	if err := c.canAsk(ctx); err != nil {
		return words{}, err
	}
	desk, err := askpass.Open(ctx, askpass.Question{Program: "ssh", Host: c.Host.Name, Why: why}, ask)
	if err != nil {
		return words{}, err
	}
	var errs bytes.Buffer
	cmd := exec.CommandContext(desk.Context(), c.ssh, args...)
	cmd.Env = append(desk.Env("SSH_ASKPASS"), "SSH_ASKPASS_REQUIRE=force")
	cmd.WaitDelay, cmd.SysProcAttr, cmd.Stderr = time.Second, silent, &limited{&errs, 64 << 10}
	cmd.Cancel = func() error { return endAll(cmd) }
	err = cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	said = words{errs.String(), desk.Clean(errs.String())}
	if closed := desk.Close(); closed != nil {
		return words{}, closed
	}
	if ctx.Err() != nil {
		return words{}, ctx.Err()
	}
	return said, err
}

// endAll stops a program with everything it started, such as the ssh that passes
// a jump host. The program must have a session of its own.
func endAll(cmd *exec.Cmd) error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

var sshVersion = regexp.MustCompile(`OpenSSH_(\d+)\.(\d+)`)

// canAsk reports whether this ssh takes answers from a helper while it could use
// a terminal. SSH_ASKPASS_REQUIRE came with OpenSSH 8.4.
func (c *Conn) canAsk(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, c.ssh, "-V")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if v := sshVersion.FindSubmatch(out); err == nil && v != nil {
		major, _ := strconv.Atoi(string(v[1]))
		minor, _ := strconv.Atoi(string(v[2]))
		if major > 8 || major == 8 && minor >= 4 {
			return nil
		}
	}
	return &askpass.TerminalError{Why: "the ssh on this computer can ask for a password only in the terminal. OpenSSH 8.4 and newer can also ask inside Rogue"}
}

// ptyWords are what sudo says when it wants a terminal, or does not know how to
// ask in another way.
var ptyWords = []string{"must have a tty", "a terminal is required", "no tty present", "usage: sudo", "invalid option", "unrecognized option"}

func wantsTerminal(said string) bool {
	for _, w := range ptyWords {
		if strings.Contains(said, w) {
			return true
		}
	}
	return false
}
