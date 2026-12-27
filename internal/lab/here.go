package lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Here runs the program docker of this computer, as the signed-in user.
func Here(ctx context.Context, args ...string) (string, error) {
	path, err := exec.LookPath("docker")
	if err != nil {
		return "", ErrNoDocker
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err = cmd.Run()
	return out.String(), Explain(ctx, errs.String(), err)
}

// Explain turns what docker said into an error.
func Explain(ctx context.Context, said string, err error) error {
	switch said = strings.TrimSpace(said); {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil || errors.Is(err, exec.ErrWaitDelay):
		return nil
	case said == "":
		return fmt.Errorf("docker: %w", err)
	}
	return fmt.Errorf("docker: %s", said[max(0, len(said)-500):])
}
