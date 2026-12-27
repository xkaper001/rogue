package runner

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
)

// On a remote tools host the runner stays while Rogue is away. Rogue reaches it
// through a private socket, which only the person who started it may use.

const (
	usualAway = 30 * time.Minute // a tool may go on this long without Rogue
	silence   = 45 * time.Second // after this long, the connection is lost
	heartbeat = 15 * time.Second
	recordAs  = "action.json"
)

// patient is a connection that counts as lost when the other side says or takes
// nothing for a while. Without it, a network that dropped would hold up a tool.
type patient struct {
	net.Conn
	wait time.Duration
}

func (p patient) Read(b []byte) (int, error) {
	if err := p.SetReadDeadline(time.Now().Add(p.wait)); err != nil {
		return 0, err
	}
	return p.Conn.Read(b)
}

func (p patient) Write(b []byte) (int, error) {
	if err := p.SetWriteDeadline(time.Now().Add(p.wait)); err != nil {
		return 0, err
	}
	n, err := p.Conn.Write(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		_ = p.Close() // half a message cannot be taken back
	}
	return n, err
}

// since is how long ago something was, also by the clock on the wall, which
// keeps going while a computer sleeps.
func since(t, now time.Time) time.Duration { return max(now.Sub(t), now.Round(0).Sub(t.Round(0))) }

// stay answers whoever connects, until Rogue is gone and nothing runs any more.
func (s *server) stay(ln net.Listener, uid uint32) error {
	s.linking.Lock()
	s.lostAt = time.Now()
	s.linking.Unlock()
	go s.accept(ln, uid)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for !s.over(time.Now()) {
		select {
		case <-tick.C:
		case <-s.quit:
			s.linking.Lock()
			s.ending = true
			s.linking.Unlock()
		}
	}
	err := ln.Close()
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.cancelAll(Interrupted)
	s.wg.Wait()
	s.linking.Lock()
	if s.link != nil {
		s.link.close()
	}
	s.linking.Unlock()
	s.stopVPN()
	if s.gate != nil {
		err = errors.Join(err, s.gate.Close())
	}
	return errors.Join(err, s.tidy())
}

// over stops what may not go on without Rogue, and reports whether the runner
// has nothing left to do.
func (s *server) over(now time.Time) bool {
	s.linking.Lock()
	defer s.linking.Unlock()
	if s.ending {
		return true
	}
	if s.link != nil {
		return false
	}
	away, busy := since(s.lostAt, now), false
	s.mu.Lock()
	for _, a := range s.actions {
		if a.end != nil {
			continue
		}
		busy = true
		if a.away > 0 && away >= a.away && a.cancel != nil {
			a.cancel(stopReason(Alone))
		}
	}
	stopped := s.stopped
	s.mu.Unlock()
	s.ending = !busy && (s.left || stopped || away >= usualAway)
	return s.ending
}

// accept serves connections from one user and turns away everyone else.
func (s *server) accept(ln net.Listener, uid uint32) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if who, err := caller(c); err != nil || who != uid {
			_ = c.Close()
			continue
		}
		go func() {
			defer c.Close()
			p := patient{c, silence}
			s.join(&link{out: p, in: &lineReader{r: p}, closer: c.Close})
		}()
	}
}

// join serves one connection. A new one takes the place of an older one, which
// may be left over from a network that dropped.
func (s *server) join(l *link) {
	m, err := l.receive()
	if err != nil {
		return
	}
	if m.Type == "stop" {
		s.stopEverything()
		_ = l.send(Message{Type: "stopped"})
		return
	}
	if s.workspace == "" {
		_ = l.send(Message{Type: "error", Code: "refused", Text: "this runner answers only the Rogue that started it"})
		return
	}
	s.linking.Lock()
	s.joins++
	turn := s.joins
	s.linking.Unlock()
	if err := s.hello(l, m); err != nil {
		return
	}
	s.linking.Lock()
	if s.ending || turn < s.turn { // a newer one was faster
		s.linking.Unlock()
		return
	}
	if s.link != nil {
		s.link.close()
	}
	s.link, s.turn, s.left = l, turn, false
	s.linking.Unlock()
	s.endProxy() // it belonged to the connection before
	_ = s.answer(l)
	s.linking.Lock()
	if s.link == l {
		s.link, s.lostAt = nil, time.Now()
		defer s.endProxy()
	}
	s.linking.Unlock()
}

// stopEverything is the emergency stop. It returns once every tool has ended.
func (s *server) stopEverything() {
	s.mu.Lock()
	s.stopped = true // first, so that nothing starts behind it
	s.mu.Unlock()
	s.cancelAll(Stopped)
	s.wg.Wait()
	s.stopVPN()
}

// follow says again what happened to an action so far. Its output is fetched.
func (s *server) follow(id string) error {
	s.mu.Lock()
	a := s.actions[id]
	if a == nil || a.carrier != nil {
		s.mu.Unlock()
		return s.fail(id, "unknown_action", "the runner has not seen this action")
	}
	tool, end, blocked, more, problem := a.tool, a.end, a.blocked, a.more, a.problem
	s.mu.Unlock()
	if tool != nil {
		if err := s.tell(Message{Type: "started", Action: id, Tool: tool}); err != nil {
			return err
		}
	}
	if end == nil {
		return nil // the rest comes when it ends
	}
	if problem != "" {
		return s.fail(id, "start", problem)
	}
	if len(blocked) > 0 || more {
		if err := s.tell(Message{Type: "blocked", Action: id, Blocked: blocked, More: more}); err != nil {
			return err
		}
	}
	return s.tell(Message{Type: "ended", Action: id, End: end})
}

// record is what the runner writes down about an action, for when it or its host
// stops before Rogue has collected the output.
type record struct {
	Action  string            `json:"action"`
	Tool    *Tool             `json:"tool,omitempty"`
	End     *End              `json:"end,omitempty"`
	Blocked []gateway.Blocked `json:"blocked,omitempty"`
	More    bool              `json:"more,omitempty"`
	Problem string            `json:"problem,omitempty"`
}

func (s *server) record(id string, a *running) error {
	if s.workspace == "" || a.carrier != nil {
		return nil // nothing outlives this connection
	}
	s.mu.Lock()
	b, err := json.Marshal(record{id, a.tool, a.end, a.blocked, a.more, a.problem})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// In one step, so that a crash never leaves half of it.
	next := filepath.Join(a.folder, recordAs+".new")
	if err := os.WriteFile(next, b, 0o600); err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(a.folder, recordAs))
}

// recall reads what an earlier runner of this workspace left behind. It must
// have ended: the caller holds the lock on the folder.
func (s *server) recall() error {
	s.actions = map[string]*running{}
	found, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	for _, f := range found {
		folder := filepath.Join(s.root, f.Name())
		if f.Name() == "empty" {
			if err := os.RemoveAll(folder); err != nil {
				return err
			}
			continue
		}
		uid, err := strconv.ParseUint(f.Name(), 10, 32)
		if err != nil || !f.IsDir() || !toolUser(uint32(uid)) {
			continue
		}
		if !s.nobody {
			killUser(uint32(uid))
		}
		if err := errors.Join(os.RemoveAll(filepath.Join(folder, "home")), os.RemoveAll(filepath.Join(folder, "stage"))); err != nil {
			return err
		}
		var r record
		b, err := os.ReadFile(filepath.Join(folder, recordAs))
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		if err != nil || !actionID.MatchString(r.Action) {
			// It never got as far as starting a tool.
			if err := os.RemoveAll(folder); err != nil {
				return err
			}
			continue
		}
		a := &running{folder: folder, tool: r.Tool, end: r.End, blocked: r.Blocked, more: r.More, problem: r.Problem}
		if a.end == nil {
			// What the gateway stopped is not known any more.
			a.end, a.more = &End{Reason: Interrupted, Exit: -1, Output: map[string]Sums{}}, true
			for _, name := range []string{Stdout, Stderr} {
				if a.end.Output[name], err = measure(filepath.Join(folder, name)); err != nil {
					return err
				}
			}
			if err := s.record(r.Action, a); err != nil {
				return err
			}
		}
		s.actions[r.Action] = a
	}
	return nil
}

func measure(file string) (Sums, error) {
	h := sha256.New()
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return Sums{SHA256: hex.EncodeToString(h.Sum(nil))}, nil
	} else if err != nil {
		return Sums{}, err
	}
	defer f.Close()
	n, err := io.Copy(h, f)
	return Sums{Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, err
}

// tidy removes the workspace's folder, unless it holds output that Rogue has
// not collected.
func (s *server) tidy() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.actions {
		if _, err := os.Stat(a.folder); err == nil {
			return os.RemoveAll(filepath.Join(s.root, "empty"))
		}
	}
	return os.RemoveAll(s.root)
}

// The first line that Connect writes. Before it, a host may print anything, such
// as a greeting from the user's own shell settings.
const (
	marker  = "rogue-runner "
	present = marker + "ready"
	absent  = marker + "none"
)

// Connect joins a running runner to this process's input and output. SSH starts
// it, as the signed-in user.
func Connect(workspace string, in io.Reader, out io.Writer) error {
	if !workspaceID.MatchString(workspace) {
		return errors.New("that is not a workspace")
	}
	c, err := net.Dial("unix", socketOf(uint32(os.Getuid()), workspace))
	if err != nil {
		_, err := fmt.Fprintln(out, absent)
		return err
	}
	defer c.Close()
	if _, err := fmt.Fprintln(out, present); err != nil {
		return err
	}
	return bridge(c, in, out)
}

// bridge ends as soon as either side does.
func bridge(c net.Conn, in io.Reader, out io.Writer) error {
	done := make(chan error, 2)
	go func() { _, err := io.Copy(c, in); done <- err }()
	go func() { _, err := io.Copy(out, c); done <- err }()
	return <-done
}

// awaitMarker skips what a host prints first, and reports whether a runner is
// there. It reads one byte at a time, so that it takes nothing of what follows.
func awaitMarker(in io.Reader) (bool, error) {
	line, b := []byte{}, []byte{0}
	for range 64 << 10 {
		if _, err := io.ReadFull(in, b); err != nil {
			return false, err
		}
		if b[0] != '\n' {
			line = append(line, b[0])
			continue
		}
		switch string(line) {
		case present:
			return true, nil
		case absent:
			return false, nil
		}
		line = line[:0]
	}
	return false, errors.New("the tools host did not answer like a runner")
}

const (
	socketDir = "/run/rogue"     // emptied when the host restarts
	stayDir   = "/var/lib/rogue" // survives it
)

func userDir(uid uint32) string { return filepath.Join(socketDir, strconv.FormatUint(uint64(uid), 10)) }

func socketOf(uid uint32, name string) string { return filepath.Join(userDir(uid), name+".sock") }

// StopAll stops every tool that this user's runners started, in every
// workspace. It needs no password.
func StopAll(out io.Writer) error {
	return stopAll(userDir(uint32(os.Getuid())), out)
}

func stopAll(dir string, out io.Writer) error {
	socks, err := filepath.Glob(filepath.Join(dir, "*.sock"))
	if err != nil {
		return err
	}
	answers := make(chan error, len(socks))
	reached := 0
	for _, path := range socks {
		c, err := net.Dial("unix", path)
		if err != nil {
			continue // left over from a runner that is gone, and so are its tools
		}
		reached++
		go func() {
			defer c.Close()
			l := newLink(patient{c, silence}, patient{c, silence})
			err := l.send(Message{Type: "stop"})
			if err == nil {
				var m Message
				if m, err = l.receive(); err == nil && m.Type != "stopped" {
					err = errors.New(cmp.Or(m.Text, "an unexpected answer"))
				}
			}
			answers <- err
		}()
	}
	var errs []error
	for range reached {
		if err := <-answers; err != nil {
			errs = append(errs, fmt.Errorf("a runner did not confirm that it stopped: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if reached == 0 {
		_, err = fmt.Fprintln(out, "Nothing is running.")
	} else {
		_, err = fmt.Fprintln(out, "Stopped every tool, in every workspace.")
	}
	return err
}
