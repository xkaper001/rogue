package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

// launchAsking starts the runner on this computer, and lets sudo ask in Rogue's
// own box. The input of sudo is the one of the runner, so the password never goes
// there: sudo gets it from a helper, which it starts only if it needs one.
func launchAsking(ctx context.Context, ask askpass.Ask) (*Client, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	desk, err := askpass.Open(ctx, askpass.Question{Program: "sudo", Why: "Rogue starts each tool as its own user"}, ask)
	if err != nil {
		return nil, err
	}
	desk.Own = "Rogue: "
	// -k is for this command alone: sudo then neither uses a password from a
	// moment ago nor remembers this one.
	cmd := exec.Command("sudo", "-k", "-A", "-p", desk.Own, "--", self, "runner")
	cmd.Env = append(desk.Env("SUDO_ASKPASS"), "LC_ALL=C")
	// Without the terminal, or sudo would write in the middle of the screens.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var errs bytes.Buffer
	early := &earlyOutput{w: &firstPart{&errs}}
	cmd.Stderr = early
	c, err := talkTo(desk.Context(), cmd)
	early.stop()
	said, clean := errs.String(), desk.Clean(errs.String())
	closed := desk.Close()
	switch {
	case err == nil && closed == nil:
		return c, nil
	case err == nil:
		_ = c.Close()
		return nil, closed
	case closed != nil:
		return nil, closed
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case askpass.WantsTerminal(said):
		return nil, &askpass.TerminalError{Why: "sudo on this computer can ask for a password only in a terminal"}
	}
	if text := askpass.Last(clean); text != "" {
		return nil, errors.New("the runner did not start, so no tool can run. It said: " + text)
	}
	return nil, fmt.Errorf("the runner did not start, so no tool can run: %w", err)
}

// talkTo starts a runner and meets it. If that does not work, the runner and sudo
// have ended when this returns, as far as this user can end them: sudo runs as
// root, and gives up when its helper and its input are gone.
func talkTo(ctx context.Context, cmd *exec.Cmd) (*Client, error) {
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the runner: %w", err)
	}
	ended := make(chan struct{})
	stop := func() error { return errors.Join(in.Close(), cmd.Wait()) }
	c, err := connect(ctx, out, in, stop)
	if err == nil {
		return c, nil
	}
	_ = in.Close()
	go func() { _ = cmd.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(giveUp):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	return nil, err
}

const giveUp = 2 * time.Second

// firstPart keeps only the beginning of what a program says.
type firstPart struct{ b *bytes.Buffer }

func (f *firstPart) Write(p []byte) (int, error) {
	const most = 64 << 10
	f.b.Write(p[:max(0, min(len(p), most-f.b.Len()))])
	return len(p), nil
}
