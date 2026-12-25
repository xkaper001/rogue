package runner

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
)

// Tool users have no account. systemd's list of user IDs marks this range as
// unused, and nothing on a Mac hands it out.
const (
	firstUID = 1879048192
	lastUID  = 2147483000
)

const (
	maxRunning  = 16
	maxOutput   = 512 << 20
	unknownRate = 50              // packets a second, if Rogue did not say
	gentle      = 3 * time.Second // between asking a tool to stop and making it
)

// toolPath is where tools are looked for, whatever the caller's own PATH says.
var toolPath = []string{"/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/sbin", "/sbin", "/snap/bin"}

// server is one running copy of the runner.
type server struct {
	linking   sync.Mutex // guards the next six
	link      *link      // nil while Rogue is away
	joins     int        // counts connections
	turn      int        // the number of this one
	lostAt    time.Time
	left      bool   // Rogue said it was closing
	ending    bool   // nobody can join any more
	workspace string // set when the runner stays while Rogue is away
	quit      chan struct{}
	quitting  sync.Once

	root   string // private folder
	path   []string
	watch  io.Writer // tells the watcher which users to clean up after
	nobody bool      // tests only: run tools as the current user
	limit  int64
	gate   gate   // nil if it could not start
	noGate string // why
	note   string // what the gateway changes on this host

	allowing sync.Mutex // held while the rules change
	allowed  int64      // the newest list in force
	onlyVPN  bool       // that list lets nothing out but through the VPN

	vpn tunnel

	mu      sync.Mutex
	uid     uint32
	actions map[string]*running
	stopped bool // by the emergency stop: nothing starts any more
	wg      sync.WaitGroup
}

// gate is what the runner needs from the gateway.
type gate interface {
	Allow(scope.Gateway) error
	Attach(rate int) (*gateway.Namespace, error)
	Lost() <-chan struct{}
	Close() error
	OpenTunnel(t gateway.Tunnel, wireGuard bool, user uint32) error
	RouteTunnel(addresses []netip.Addr, routes []netip.Prefix) error
	CloseTunnel() error
	InRouter(f func() error) error
	LookUp(ctx context.Context, name string) (scope.Lookup, error)
}

type running struct {
	folder string
	cancel context.CancelCauseFunc
	away   time.Duration // it may go on this long without Rogue. 0 is forever

	// What Rogue may ask for again after it was away.
	tool    *Tool // nil until it started
	end     *End  // nil while it runs
	blocked []gateway.Blocked
	more    bool
	problem string // why it did not start

	reaches bool // it may contact something
}

type stopReason string

func (s stopReason) Error() string { return string(s) }

// Serve answers messages until the connection closes. Then it stops every tool
// and removes what it made. It must run as root.
func Serve(in io.Reader, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("the runner needs root, so that it can start each tool as another user")
	}
	// Ctrl-C in Rogue's terminal, or Rogue closing, must not stop the runner
	// halfway. It ends when the connection closes. Caught, not ignored, because
	// tools would inherit an ignored signal.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGINT, syscall.SIGHUP, syscall.SIGPIPE)
	defer signal.Stop(caught)
	watch, err := startWatcher()
	if err != nil {
		return fmt.Errorf("starting the watcher: %w", err)
	}
	removeLeftovers()
	root, unlock, err := makeRoot()
	if err != nil {
		return err
	}
	defer unlock()
	uid, err := randomUID()
	if err != nil {
		return err
	}
	s := &server{link: newLink(in, out), root: root, path: toolPath, watch: watch, uid: uid, limit: maxOutput, actions: map[string]*running{}}
	if err := s.openGate(); err != nil {
		return err
	}
	noStop, err := s.answerStop()
	if err != nil {
		if s.gate != nil {
			err = errors.Join(err, s.gate.Close())
		}
		return fmt.Errorf("making the emergency stop: %w", err)
	}
	defer noStop()
	return s.serve()
}

// openGate starts the gateway, or notes why it could not.
func (s *server) openGate() error {
	if g, err := gateway.Open(); err != nil {
		s.noGate = err.Error()
	} else {
		if _, err := fmt.Fprintln(s.watch, gatewayLine+g.Name()); err != nil {
			return errors.Join(err, g.Close())
		}
		if err := s.startNames(g); err != nil {
			s.noGate = errors.Join(err, g.Close()).Error()
		} else {
			s.gate, s.note = g, g.Note()
			s.vpn.drive = s.driveVPN
		}
	}
	return nil
}

// startNames starts the name server for tools, as a user of its own.
func (s *server) startNames(g *gateway.Gateway) error {
	empty := filepath.Join(s.root, "empty")
	if err := os.Mkdir(empty, 0o555); err != nil {
		return err
	}
	uid := s.uid
	s.uid++
	if _, err := fmt.Fprintln(s.watch, uid); err != nil {
		return err
	}
	return g.StartNames(uid, empty)
}

func randomUID() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return firstUID + binary.BigEndian.Uint32(b[:])%(lastUID-firstUID-1_000_000), nil
}

// serve answers one connection, and ends with it.
func (s *server) serve() error {
	if s.actions == nil {
		s.actions = map[string]*running{}
	}
	err := s.greet(s.link)
	if err == nil {
		err = s.answer(s.link)
	}
	s.cancelAll(Cancelled)
	s.wg.Wait()
	s.stopVPN()
	if s.gate != nil {
		err = errors.Join(err, s.gate.Close())
	}
	return errors.Join(err, os.RemoveAll(s.root))
}

func (s *server) cancelAll(why stopReason) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.actions {
		if a.cancel != nil {
			a.cancel(why)
		}
	}
}

// OwnAddresses lists the addresses of the computer it runs on.
func OwnAddresses() []netip.Addr {
	var out []netip.Addr
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// greet waits for the first message and answers it.
func (s *server) greet(l *link) error {
	m, err := l.receive()
	if err != nil {
		return err
	}
	return s.hello(l, m)
}

func (s *server) hello(l *link, m Message) error {
	if m.Type != "hello" || m.Version != Version {
		_ = l.send(Message{Type: "error", Code: "version", Text: "this runner does not match this version of Rogue"})
		return errors.New("the versions differ")
	}
	if m.Workspace != s.workspace {
		_ = l.send(Message{Type: "error", Code: "refused", Text: "this runner belongs to another workspace"})
		return errors.New("the workspaces differ")
	}
	s.allowing.Lock()
	allowed := s.allowed
	s.allowing.Unlock()
	return l.send(Message{Type: "hello", Version: Version, Workspace: s.workspace, Gateway: s.gate != nil, Text: s.noGate + s.note, Now: time.Now(), Allowed: allowed, Addresses: OwnAddresses(), VPN: s.vpn.now()})
}

// tell sends a message if Rogue is there. What it misses, it can ask for again.
func (s *server) tell(m Message) error {
	s.linking.Lock()
	l := s.link
	s.linking.Unlock()
	if l == nil {
		return nil
	}
	return l.send(m)
}

// answer handles messages until the connection closes.
func (s *server) answer(l *link) error {
	for {
		m, err := l.receive()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err // after a bad message nothing that follows can be trusted
		}
		if m.Action != "" && !actionID.MatchString(m.Action) {
			return errors.New("an action ID is malformed")
		}
		switch m.Type {
		case "start":
			err = s.start(m.Action, m.Start)
		case "allow":
			err = s.allow(m.Allow)
		case "cancel":
			err = s.cancel(m.Action)
		case "status":
			err = s.tell(Message{Type: "status", Known: s.known("")})
		case "follow":
			err = s.follow(m.Action)
		case "vpn_start":
			err = s.startVPN(m.Connect)
		case "vpn_stop":
			s.stopVPN()
			err = s.tell(Message{Type: "vpn_state", VPN: s.vpn.now()})
		case "lookup":
			s.lookUp(m.Text)
		case "ping":
			err = s.tell(Message{Type: "pong"})
		case "bye":
			s.linking.Lock()
			s.left = s.link == l
			s.linking.Unlock()
			return nil
		case "fetch":
			err = s.fetch(m)
		case "delete":
			err = s.delete(m.Action)
		case "inventory":
			err = s.tell(Message{Type: "inventory", Tools: s.inventory()})
		default:
			err = s.fail(m.Action, "unknown", fmt.Sprintf("the runner does not know the message %q", m.Type))
		}
		// Rogue may have closed right after its last messages. A runner that stays
		// still reads those: one of them says so.
		if err != nil && s.workspace == "" {
			return err
		}
	}
}

// allow changes what may pass, also for tools that are running.
func (s *server) allow(a *Allow) error {
	if a == nil {
		return s.fail("", "refused", "there is no list of what may pass")
	}
	if err := s.permit(a); err != nil {
		return s.send("allowed", err)
	}
	return s.send("allowed", nil)
}

// send answers a message that belongs to no action.
func (s *server) send(kind string, err error) error {
	m := Message{Type: kind}
	if err != nil {
		m.Code, m.Text = "gateway", err.Error()
	}
	return s.tell(m)
}

func (s *server) permit(a *Allow) error {
	if s.gate == nil {
		return errors.New("the gateway is not running: " + s.noGate)
	}
	s.allowing.Lock()
	defer s.allowing.Unlock()
	if a.Number < s.allowed {
		return nil // the newer list holds
	}
	if err := s.gate.Allow(a.Scope); err != nil {
		return err
	}
	s.allowed, s.onlyVPN = a.Number, a.Scope.OnlyVPN
	return nil
}

func (s *server) fail(action, code, text string) error {
	return s.tell(Message{Type: "error", Action: action, Code: code, Text: text})
}

func (s *server) known(only string) []Finished {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Finished
	for id, a := range s.actions {
		if only == "" || id == only {
			out = append(out, Finished{Action: id, End: a.end})
		}
	}
	slices.SortFunc(out, func(a, b Finished) int { return strings.Compare(a.Action, b.Action) })
	return out
}

func (s *server) start(id string, st *Start) error {
	if id == "" {
		return s.fail(id, "refused", "the action has no ID")
	}
	if known := s.known(id); known != nil { // never run twice
		return s.tell(Message{Type: "status", Action: id, Known: known})
	}
	if err := st.check(); err != nil {
		return s.fail(id, "refused", err.Error())
	}
	if s.gate == nil && !st.Unprotected {
		return s.fail(id, "no_gateway", "the gateway could not start, and nobody allowed running without it: "+s.noGate)
	}
	if s.gate != nil && st.Allow != nil {
		if err := s.permit(st.Allow); err != nil {
			return s.fail(id, "gateway", err.Error())
		}
	}
	if st.Allow != nil && s.gate != nil && s.vpnMissing() {
		return s.fail(id, "no_vpn", "the VPN of this workspace is not connected, so nothing may start")
	}
	if !st.EndsAt.IsZero() && !time.Now().Round(0).Before(st.EndsAt) {
		return s.fail(id, "too_late", "the time allowed for testing is over")
	}
	s.mu.Lock()
	stopped := s.stopped
	s.mu.Unlock()
	if stopped {
		return s.fail(id, "stopped", "everything was stopped on the tools host")
	}
	tool, err := s.find(st.Argv[0])
	if err != nil {
		return s.fail(id, "no_tool", err.Error())
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	s.mu.Lock()
	busy := 0
	for _, a := range s.actions {
		if a.end == nil {
			busy++
		}
	}
	if busy >= maxRunning || s.stopped {
		s.mu.Unlock()
		cancel(nil)
		return s.fail(id, "busy", "too many actions are running")
	}
	uid := s.uid
	s.uid++
	a := &running{folder: filepath.Join(s.root, strconv.FormatUint(uint64(uid), 10)), cancel: cancel, away: cmp.Or(st.Away, usualAway)}
	if st.LetFinish {
		a.away = 0
	}
	s.actions[id] = a
	a.reaches = st.Allow != nil
	s.wg.Add(1) // here, so that the emergency stop waits for it
	s.mu.Unlock()

	home, err := s.prepare(a.folder, uid, st.Files)
	if err == nil {
		err = s.record(id, a)
	}
	if err != nil {
		cancel(nil)
		s.finish(a, &End{Reason: SaveFailed, Exit: -1})
		s.wg.Done()
		return s.fail(id, "disk", "the runner could not make a folder for the tool: "+err.Error())
	}
	go func() {
		defer s.wg.Done()
		defer cancel(nil)
		end, err := s.run(ctx, id, a.folder, home, uid, tool, st)
		if err != nil {
			s.mu.Lock()
			a.problem = err.Error()
			s.mu.Unlock()
		}
		s.finish(a, end)
		if err := s.record(id, a); err != nil {
			_ = s.tell(Message{Type: "error", Code: "disk", Text: "the runner could not write down that a tool ended: " + err.Error()})
		}
		if err != nil {
			_ = s.fail(id, "start", err.Error())
			return
		}
		_ = s.tell(Message{Type: "ended", Action: id, End: end})
	}()
	return nil
}

func (s *server) finish(a *running, end *End) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.end, a.cancel = end, nil
}

// prepare makes the folder a tool runs in. The tool owns its home and nothing
// else: its output is kept beside it, where it cannot change what it wrote.
func (s *server) prepare(folder string, uid uint32, files map[string][]byte) (home string, err error) {
	if !s.nobody {
		if _, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
			return "", errors.New("the user ID for this tool is taken")
		}
		if _, err := fmt.Fprintln(s.watch, uid); err != nil {
			return "", err
		}
	}
	// Others may pass through, to reach the home, but not look around.
	if err := errors.Join(os.Mkdir(folder, 0o711), os.Chmod(folder, 0o711)); err != nil {
		return "", err
	}
	home = filepath.Join(folder, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return "", err
	}
	for name, content := range files {
		p := filepath.Join(home, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			return "", err
		}
		if !s.nobody {
			if err := os.Lchown(p, int(uid), int(uid)); err != nil {
				return "", err
			}
		}
	}
	if !s.nobody {
		return home, os.Lchown(home, int(uid), int(uid)) // last, so that nobody else could change it meanwhile
	}
	return home, nil
}

func (s *server) find(name string) (Tool, error) {
	for _, dir := range s.path {
		p, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			return Tool{}, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return Tool{}, err
		}
		return Tool{Name: name, Path: filepath.Join(dir, name), SHA256: hex.EncodeToString(h.Sum(nil))}, nil
	}
	return Tool{}, fmt.Errorf("%s is not installed on the tools host", name)
}

// process is a tool that can be started.
type process struct {
	*exec.Cmd
	begin func() error         // finishes starting it
	exit  func(wait error) int // -1 if a signal ended it
	close func()
}

func plain(cmd *exec.Cmd) *process {
	return &process{Cmd: cmd, begin: func() error { return nil }, close: func() {}, exit: func(wait error) int {
		var exit *exec.ExitError
		if wait == nil {
			return 0
		} else if errors.As(wait, &exit) {
			return exit.ExitCode()
		}
		return -1
	}}
}

func (s *server) command(path, home string, uid uint32, st *Start) *exec.Cmd {
	cmd := &exec.Cmd{Path: path, Args: st.Argv, Dir: home, SysProcAttr: &syscall.SysProcAttr{}}
	cmd.Env = []string{"PATH=" + strings.Join(s.path, ":"), "HOME=" + home, "TMPDIR=" + home, "LANG=C.UTF-8", "TERM=dumb"}
	for name, value := range st.Env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	if !s.nobody {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}
	}
	// A session of its own: no terminal to read from, and Ctrl-C in Rogue's
	// terminal does not reach it.
	cmd.SysProcAttr.Setsid = true
	isolate(cmd.SysProcAttr, st.RawSockets && !s.nobody)
	return cmd
}

// run starts the tool and waits for it and everything it started.
func (s *server) run(ctx context.Context, id, folder, home string, uid uint32, tool Tool, st *Start) (*End, error) {
	end := &End{Exit: -1, Reason: SaveFailed, Output: map[string]Sums{}}
	cmd := plain(s.command(tool.Path, home, uid, st))
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var names []byte
	var ns *gateway.Namespace
	enter, found := func() error { return nil }, func() []gateway.Found { return nil }
	if s.gate != nil {
		var err error
		ns, err = s.gate.Attach(cmp.Or(st.Rate, unknownRate))
		if err != nil {
			return end, fmt.Errorf("the gateway could not make a network for %s: %w", tool.Name, err)
		}
		defer func() { _ = ns.Close() }()
		enter, found = ns.Enter, ns.Found
		names = fmt.Appendf(nil, "nameserver %s\n", ns.NameServer())
		go func() {
			select {
			case <-s.gate.Lost():
				stop(stopReason(NoGateway))
			case <-ctx.Done():
			}
		}()
	}
	if !s.nobody {
		var err error
		o := order{Home: home, Stage: filepath.Join(folder, "stage"), UID: uid, Raw: st.RawSockets, Names: names}
		if cmd, err = sandboxed(cmd.Cmd, o); err != nil {
			return end, err
		}
	}
	defer cmd.close()

	var streams sync.WaitGroup
	var readers, writers []*os.File
	closeAll := func(files []*os.File) {
		for _, f := range files {
			_ = f.Close()
		}
	}
	sums := map[string]*Sums{Stdout: {}, Stderr: {}}
	saved := map[string]*os.File{}
	for _, name := range []string{Stdout, Stderr} {
		f, err := os.OpenFile(filepath.Join(folder, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			closeAll(slices.Concat(readers, writers))
			return end, err
		}
		defer f.Close()
		saved[name] = f
		r, w, err := os.Pipe()
		if err != nil {
			closeAll(slices.Concat(readers, writers))
			return end, err
		}
		readers, writers = append(readers, r), append(writers, w)
	}
	cmd.Stdout, cmd.Stderr = writers[0], writers[1] // no stdin: exec opens /dev/null

	exited := make(chan error, 1)
	started := make(chan error)
	go func() {
		// The limits set on this thread pass to the tool. The thread must stay
		// until the tool ends, because on Linux the tool is stopped with it.
		runtime.LockOSThread()
		if err := errors.Join(enter(), limitThread()); err != nil {
			started <- err
			return
		}
		err := cmd.Start()
		if err == nil {
			if err = cmd.begin(); err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}
		started <- err
		if err == nil {
			exited <- cmd.Wait()
		}
	}()
	err := <-started
	closeAll(writers)
	if err != nil {
		closeAll(readers)
		return end, fmt.Errorf("%s did not start: %w", tool.Name, err)
	}
	s.mu.Lock()
	s.actions[id].tool = &tool
	s.mu.Unlock()
	_ = s.tell(Message{Type: "started", Action: id, Tool: &tool})

	for i, name := range []string{Stdout, Stderr} {
		streams.Go(func() {
			if err := s.copyStream(id, name, readers[i], saved[name], sums[name]); err != nil {
				stop(err)
				_, _ = io.Copy(io.Discard, readers[i]) // let the tool end by itself
			}
		})
	}
	go s.timeLimit(ctx, st, stop)

	var waitErr error
	select {
	case waitErr = <-exited:
	case <-ctx.Done():
		s.signal(uid, cmd.Process.Pid, syscall.SIGTERM)
		select {
		case waitErr = <-exited:
		case <-time.After(gentle):
			s.killAll(uid, cmd.Process.Pid)
			waitErr = <-exited
		}
	}
	// Whatever the tool left running ends with it.
	s.killAll(uid, cmd.Process.Pid)
	streams.Wait()
	closeAll(readers)
	end.Found = found()
	if ns != nil {
		list, more, err := ns.Blocked()
		// If the list cannot be read, nobody can say which ports were tested.
		if len(list) > 0 || more || err != nil {
			s.mu.Lock()
			s.actions[id].blocked, s.actions[id].more = list, more || err != nil
			s.mu.Unlock()
			_ = s.tell(Message{Type: "blocked", Action: id, Blocked: list, More: more || err != nil})
		}
	}

	end.Reason = Exited
	if ctx.Err() != nil {
		var why stopReason
		if errors.As(context.Cause(ctx), &why) {
			end.Reason = string(why)
		} else {
			end.Reason = SaveFailed
		}
	}
	end.Exit = cmd.exit(waitErr)
	for name, sum := range sums {
		if err := saved[name].Sync(); err != nil {
			end.Reason = SaveFailed
		}
		end.Output[name] = *sum
	}
	return end, os.RemoveAll(home)
}

func (s *server) copyStream(id, name string, r io.Reader, f io.Writer, sum *Sums) error {
	var h hash.Hash = sha256.New()
	defer func() { sum.SHA256 = hex.EncodeToString(h.Sum(nil)) }()
	buf := make([]byte, pieceSize)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if sum.Size+int64(n) > s.limit {
				return stopReason(TooMuch)
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return stopReason(SaveFailed)
			}
			h.Write(buf[:n])
			// If Rogue is gone, the output is still saved here.
			_ = s.tell(Message{Type: "output", Action: id, Stream: name, Position: sum.Size, Data: buf[:n]})
			sum.Size += int64(n)
		}
		if err != nil {
			return nil // the tool closed its side
		}
	}
}

// timeLimit watches both the length and the clock on the wall, which keeps
// going while a computer sleeps.
func (s *server) timeLimit(ctx context.Context, st *Start, stop context.CancelCauseFunc) {
	begin := time.Now()
	ends := begin.Round(0).Add(st.TimeLimit)
	if !st.EndsAt.IsZero() && st.EndsAt.Before(ends) {
		ends = st.EndsAt.Round(0)
	}
	tick := time.NewTicker(min(time.Second, st.TimeLimit))
	defer tick.Stop()
	for time.Since(begin) < st.TimeLimit && time.Now().Round(0).Before(ends) {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
	stop(stopReason(TimedOut))
}

func (s *server) cancel(id string) error {
	s.mu.Lock()
	a := s.actions[id]
	if a != nil && a.cancel != nil {
		a.cancel(stopReason(Cancelled))
	}
	s.mu.Unlock()
	if a == nil {
		return s.fail(id, "unknown_action", "the runner has not seen this action")
	}
	return nil // "ended" follows once it has really stopped
}

func (s *server) fetch(m Message) error {
	s.mu.Lock()
	a := s.actions[m.Action]
	s.mu.Unlock()
	if a == nil || m.Stream != Stdout && m.Stream != Stderr || m.Position < 0 {
		return s.fail(m.Action, "unknown_action", "the runner does not have this output")
	}
	f, err := os.Open(filepath.Join(a.folder, m.Stream))
	if err != nil {
		return s.fail(m.Action, "disk", "the output cannot be read")
	}
	defer f.Close()
	buf := make([]byte, pieceSize)
	n, err := f.ReadAt(buf, m.Position)
	if err != nil && !errors.Is(err, io.EOF) {
		return s.fail(m.Action, "disk", "the output cannot be read")
	}
	return s.tell(Message{Type: "fetched", Action: m.Action, Stream: m.Stream, Position: m.Position, Data: buf[:n]})
}

// delete removes collected output. The action stays known, so that it can never
// run twice.
func (s *server) delete(id string) error {
	s.mu.Lock()
	a := s.actions[id]
	done := a != nil && a.end != nil
	s.mu.Unlock()
	if !done {
		return s.fail(id, "unknown_action", "the runner has no finished action with this ID")
	}
	if err := os.RemoveAll(a.folder); err != nil {
		return s.fail(id, "disk", "the output could not be removed")
	}
	return s.tell(Message{Type: "deleted", Action: id})
}

// versionArgs lists the tools Rogue knows and how each tells its version.
var versionArgs = map[string]string{
	"nmap": "--version", "dig": "-v", "whatweb": "--version", "curl": "--version", "ffuf": "-V", "nuclei": "-version",
	"bash": "--version",
}

func (s *server) inventory() []Tool {
	var out []Tool
	for name := range versionArgs {
		if t, err := s.find(name); err == nil {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b Tool) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// ToolNames lists the tools Rogue knows, and where a runner looks for them.
func ToolNames() (names, folders []string) {
	return slices.Sorted(maps.Keys(versionArgs)), slices.Clone(toolPath)
}

// VersionCommand is the command that shows a tool's version, or nil.
func VersionCommand(tool string) []string {
	if arg, ok := versionArgs[tool]; ok {
		return []string{tool, arg}
	}
	return nil
}

// toolUser reports whether a user ID is one the runner hands out. Nothing that
// belongs to anyone else is ever signalled.
func toolUser(uid uint32) bool { return uid >= firstUID && uid <= lastUID }

// groupOf turns a process ID into the number that means its whole group. It
// refuses 0 and 1, which would mean the runner's own group, or every process.
func groupOf(pid int) (int, bool) { return -pid, pid > 1 }

// signal reaches every process of a tool.
func (s *server) signal(uid uint32, pid int, sig syscall.Signal) {
	if s.nobody {
		if group, ok := groupOf(pid); ok {
			_ = syscall.Kill(group, sig)
		}
		return
	}
	signalUser(uid, sig)
}

func (s *server) killAll(uid uint32, pid int) {
	if s.nobody {
		s.signal(uid, pid, syscall.SIGKILL)
		return
	}
	killUser(uid)
}

// signalUser signals every process of a tool user, and returns how many it found.
func signalUser(uid uint32, sig syscall.Signal) int {
	if !toolUser(uid) {
		return 0
	}
	pids, err := userProcesses(uid)
	if err != nil {
		return -1
	}
	for _, p := range pids {
		if p > 1 {
			_ = syscall.Kill(p, sig)
		}
	}
	return len(pids)
}

// killUser ends every process of a tool user. Each round first freezes what it
// finds, so that a tool cannot outrun it by starting copies of itself.
func killUser(uid uint32) {
	for range 200 {
		if signalUser(uid, syscall.SIGSTOP) == 0 {
			return
		}
		signalUser(uid, syscall.SIGKILL)
		time.Sleep(10 * time.Millisecond)
	}
}
