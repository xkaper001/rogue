package askpass

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Desk answers the questions of one run of ssh or sudo. Both start a helper when
// they need an answer. The helper is Rogue's own program, and reaches the desk
// through a socket that only this user can open, with a token that is good for
// this one run.
type Desk struct {
	Given        // what was typed so far
	Own   string // the prompt that Rogue itself set, which says nothing new

	q      Question
	ask    Ask
	dir    string
	token  string
	ln     net.Listener
	ctx    context.Context
	stop   context.CancelFunc
	wg     sync.WaitGroup
	one    sync.Mutex // one question at a time
	seen   map[string]bool
	failed error // why a question got no answer. Guarded by one
}

const (
	tokenSize = 32 // bytes, twice as many as text
	mostSaid  = 4 << 10
	patience  = 5 * time.Second // for a helper to say who it is
)

// Open makes a desk. q is the question in Rogue's words, and each one gets what
// the program said added. Close it once the program has ended.
func Open(ctx context.Context, q Question, ask Ask) (*Desk, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	key := make([]byte, tokenSize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// The path of a socket may be only about 100 characters long, and the usual
	// temporary folder of a Mac is too long. MkdirTemp makes it private.
	dir, err := os.MkdirTemp("/tmp", "rogue-")
	if err != nil {
		return nil, err
	}
	d := &Desk{q: q, ask: ask, dir: dir, token: hex.EncodeToString(key), seen: map[string]bool{}}
	if err = os.Symlink(self, d.helper()); err == nil {
		d.ln, err = net.Listen("unix", filepath.Join(dir, "ask"))
	}
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	d.ctx, d.stop = context.WithCancel(ctx)
	d.wg.Go(d.listen)
	return d, nil
}

// ssh and sudo take only the path of a helper, without arguments, so its name
// says what it is for.
func (d *Desk) helper() string { return filepath.Join(d.dir, helperName) }

// Env is the environment for the program that may ask. named is the variable
// that it reads the helper from.
func (d *Desk) Env(named string) []string {
	return append(os.Environ(), named+"="+d.helper(), socketVar+"="+d.ln.Addr().String(), tokenVar+"="+d.token)
}

// Context ends when a question got no answer, so that the program can end too.
func (d *Desk) Context() context.Context { return d.ctx }

// Close takes back a question that is still open, and says why one got no
// answer.
func (d *Desk) Close() error {
	d.stop()
	_ = d.ln.Close()
	d.wg.Wait()
	d.Wipe()
	return errors.Join(d.failed, os.RemoveAll(d.dir))
}

func (d *Desk) listen() {
	for {
		c, err := d.ln.Accept()
		if err != nil {
			return
		}
		d.wg.Go(func() { d.serve(c) })
	}
}

// What a helper asks for, and what it gets.
const (
	wantsAnswer = 'q'
	wantsYes    = 'c' // a permission, which Rogue never gives
	wantsNone   = 'n' // only a notice

	answered = '+'
)

func (d *Desk) serve(c net.Conn) {
	defer c.Close()
	defer context.AfterFunc(d.ctx, func() { _ = c.Close() })()
	_ = c.SetDeadline(time.Now().Add(patience))
	head := make([]byte, 2*tokenSize+3)
	if _, err := io.ReadFull(c, head); err != nil || subtle.ConstantTimeCompare(head[:2*tokenSize], []byte(d.token)) != 1 {
		return // somebody else, who is told nothing and shown to nobody
	}
	kind, size := head[2*tokenSize], binary.BigEndian.Uint16(head[2*tokenSize+1:])
	text := make([]byte, min(int(size), mostSaid))
	if _, err := io.ReadFull(c, text); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	// ssh ends the helper when it needs it no more, and then nobody waits.
	ctx, gone := context.WithCancel(d.ctx)
	defer gone()
	d.wg.Go(func() {
		_, _ = c.Read(make([]byte, 1))
		gone()
	})
	s, err := d.answer(ctx, kind, string(text))
	if err != nil {
		return
	}
	_, _ = c.Write([]byte{answered})
	_, _ = c.Write(s)
}

// answer gets one answer. After one that did not come, the rest get none either.
func (d *Desk) answer(ctx context.Context, kind byte, said string) (Secret, error) {
	d.one.Lock()
	defer d.one.Unlock()
	if d.failed != nil || ctx.Err() != nil {
		return nil, errors.Join(d.failed, ctx.Err())
	}
	q := d.q
	if q.Said = said; said == d.Own {
		q.Said = ""
	}
	if q.Notice = kind == wantsNone; !q.Notice {
		q.Again, d.seen[said] = d.seen[said], true
	}
	var s Secret
	err := unshowable(q, kind)
	if err == nil {
		s, err = d.ask(ctx, q)
	}
	if err == nil {
		err = s.Check()
	}
	if err != nil {
		s.Wipe()
		if q.Notice || errors.Is(err, ctx.Err()) {
			return nil, err // whoever asked has ended, and says itself why
		}
		d.failed = err
		d.stop()
		return nil, err
	}
	d.Add(s)
	return s, nil
}

// unshowable refuses what only the terminal may ask. Rogue shows the key of a
// tools host itself, and never answers for another one.
func unshowable(q Question, kind byte) error {
	switch {
	case kind == wantsYes:
		return &TerminalError{q.Program + " asks for a permission that Rogue cannot show"}
	case strings.Contains(q.Said, "(yes/no"), strings.Contains(q.Said, "authenticity of host"):
		return &TerminalError{q.Program + " asks about the key of a machine on the way that you have not confirmed yet, and Rogue never answers that"}
	}
	return nil
}
