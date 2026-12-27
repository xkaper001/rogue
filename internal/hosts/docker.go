package hosts

import (
	"bytes"
	"context"
	"errors"
	"os/exec"

	"github.com/xkaper001/rogue/internal/lab"
)

const dockerScript = `command -v docker >/dev/null 2>&1 || exit 127
exec docker "$@"`

// Docker runs the program docker of the host, as the user who signed in. It
// needs the shared connection.
func (c *Conn) Docker(ctx context.Context, args ...string) (string, error) {
	cmd := c.command(ctx, false, quote(append([]string{"sh", "-c", dockerScript, "rogue"}, args...)...))
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &limited{&out, 1 << 20}, &limited{&errs, 64 << 10}
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil {
		switch exit.ExitCode() {
		case 127:
			return "", lab.ErrNoDocker
		case 255: // from ssh itself
			return "", explain(errs.String(), err)
		}
	}
	return out.String(), lab.Explain(ctx, errs.String(), err)
}
