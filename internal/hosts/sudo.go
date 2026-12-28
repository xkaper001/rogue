package hosts

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
)

// stuck is how long sudo may wait behind words that are not Rogue's prompt,
// before Rogue takes them for a question it cannot show.
var stuck = 4 * time.Second

// sudoAsking runs a command with sudo on the host, over the shared connection and
// without a terminal there. sudo reads the password from its input, which the
// command it starts gets after it. So Rogue sends one only after its own prompt
// arrived, once each time. Where sudo needs no password, nothing is ever sent.
func (c *Conn) sudoAsking(ctx context.Context, ask askpass.Ask, why, line string) error {
	prompt := "rogue-" + rand.Text() + ": "
	// -k is for this command alone: sudo then neither uses a password from a
	// moment ago nor remembers this one.
	as := `if [ "$(id -u)" = 0 ]; then exec ` + line + `; else exec env LC_ALL=C sudo -k -S -p ` + quote(prompt) + ` -- ` + line + `; fi`
	run, end := context.WithCancel(ctx)
	defer end()
	cmd := c.command(run, false, quote("sh", "-c", as))
	cmd.Cancel = func() error { return endAll(cmd) }
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	var out bytes.Buffer
	said := &reader{prompt: []byte(prompt), stirred: make(chan struct{}, 1)}
	cmd.Stdout, cmd.Stderr = &limited{&out, 64 << 10}, said
	if err := cmd.Start(); err != nil {
		return err
	}
	var given askpass.Given
	defer given.Wipe()
	q := askpass.Question{Program: "sudo", Host: c.Host.Name, Why: why}
	asked := make(chan error, 1)
	go func() {
		err := said.answer(run, q, ask, in, &given)
		end() // nobody waits for sudo without an answer
		asked <- err
	}()
	err = cmd.Wait()
	ended := run.Err() == nil // by itself
	end()
	if err := <-asked; !ended && err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	all := said.text() + out.String()
	return c.sudoSaid(err, words{all, given.Clean(all)})
}

// sudoSaid explains how a command with sudo ended.
func (c *Conn) sudoSaid(err error, said words) error {
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
		return nil
	case !errors.As(err, &exit):
		return err
	case exit.ExitCode() == 255:
		return fmt.Errorf("%w: the connection broke", ErrUnreachable)
	case askpass.WantsTerminal(said.all):
		return &askpass.TerminalError{Why: "sudo on " + c.Host.Name + " can ask for a password only in a terminal"}
	}
	text := askpass.Last(said.clean)
	if text == "" {
		return errors.New("the tools host could not do that, and did not say why")
	}
	return errors.New("the tools host could not do that. It said: " + text)
}

// reader reads what sudo says, and finds Rogue's prompt in it.
type reader struct {
	prompt  []byte
	stirred chan struct{} // something new came

	mu      sync.Mutex
	said    bytes.Buffer // without the prompts
	line    int          // where the line that is not finished yet begins
	waiting int          // prompts without an answer
}

const mostSaid = 64 << 10

func (r *reader) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range p {
		if r.said.Len() >= mostSaid {
			break // only a hostile host says this much, and it gets no more answers
		}
		r.said.WriteByte(b)
		if b == '\n' {
			r.line = r.said.Len()
		} else if text := r.said.Bytes(); bytes.HasSuffix(text, r.prompt) {
			r.said.Truncate(len(text) - len(r.prompt))
			r.waiting++
		}
	}
	select {
	case r.stirred <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (r *reader) text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.said.String()
}

// next takes one prompt if there is any. Otherwise it says whether a line stands
// there unfinished, which may be a question of somebody else.
func (r *reader) next() (prompt, open bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting > 0 {
		r.waiting--
		return true, false
	}
	return false, len(bytes.TrimSpace(r.said.Bytes()[min(r.line, r.said.Len()):])) > 0
}

// handled forgets the line that a prompt was on.
func (r *reader) handled() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.line = r.said.Len()
}

// answer sends one answer for each prompt, until the context ends.
func (r *reader) answer(ctx context.Context, q askpass.Question, ask askpass.Ask, to io.Writer, given *askpass.Given) error {
	for {
		prompt, open := r.next()
		if prompt {
			s, err := ask(ctx, q)
			if err == nil {
				err = s.Check()
			}
			if err != nil {
				s.Wipe()
				return err
			}
			given.Add(s)
			r.handled()
			line := append(append(make(askpass.Secret, 0, len(s)+1), s...), '\n')
			_, err = to.Write(line)
			line.Wipe()
			if err != nil {
				return context.Canceled // the connection is gone, which is said elsewhere
			}
			q.Again = true
			continue
		}
		var late <-chan time.Time
		if open {
			late = time.After(stuck)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.stirred:
		case <-late:
			return &askpass.TerminalError{Why: "sudo on " + q.Host + " asks something that Rogue cannot show"}
		}
	}
}
