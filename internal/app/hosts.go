package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/runner"
)

const (
	hostsFile = "hosts.json"
	pinFolder = "hosts" // the host keys the operator confirmed
)

// ToolsHost is a computer that tools can run on, as it was when Rogue last
// looked at it.
type ToolsHost struct {
	Name        string    `json:"name"`
	User        string    `json:"user,omitempty"`
	Default     bool      `json:"default,omitempty"` // new workspaces use it
	Checked     time.Time `json:"checked"`
	Fingerprint string    `json:"fingerprint"`
	Tools       []string  `json:"tools,omitempty"`
	Address     string    `json:"address,omitempty"`
	Encrypted   string    `json:"encrypted,omitempty"` // yes, no or unknown
}

// HostLink is a way to a tools host.
type HostLink interface {
	ReadKey(context.Context, *hosts.Terminal) (hosts.Key, error)
	Confirm(hosts.Key) error
	Forget() error
	SignIn(context.Context, *hosts.Terminal) error
	Look(context.Context) (hosts.Report, error)
	Install(context.Context, *hosts.Terminal, hosts.Program) error
	Start(ctx context.Context, t *hosts.Terminal, workspace string) error
	Docker(ctx context.Context, args ...string) (string, error)
	Join(ctx context.Context, workspace string, changed func(up bool)) (engine.RemoteRunner, error)
	Close() error
}

type sshLink struct{ *hosts.Conn }

func (l sshLink) Join(ctx context.Context, workspace string, changed func(bool)) (engine.RemoteRunner, error) {
	c, err := runner.Join(ctx, workspace, l.Dial(workspace), changed)
	if err != nil {
		return nil, err // not c, which would be a nil that is not nil
	}
	return c, nil
}

func (a *App) reach(h hosts.Host) (HostLink, error) {
	if a.Reach != nil {
		return a.Reach(h)
	}
	dir, err := home()
	if err != nil {
		return nil, err
	}
	c, err := hosts.New(h, filepath.Join(dir, pinFolder))
	if err != nil {
		return nil, err
	}
	return sshLink{c}, nil
}

func (a *App) program(arch string) (hosts.Program, error) {
	if a.Program != nil {
		return a.Program(arch)
	}
	return hosts.FindProgram(arch)
}

// theTerminal is where ssh and sudo ask for passwords.
func theTerminal() *hosts.Terminal {
	return &hosts.Terminal{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
}

// Hosts lists the known tools hosts besides this computer.
func (a *App) Hosts() ([]ToolsHost, error) {
	a.files.Lock()
	defer a.files.Unlock()
	return readHosts()
}

func readHosts() (list []ToolsHost, err error) {
	err = readFile(hostsFile, &list)
	return list, err
}

func (a *App) changeHosts(change func([]ToolsHost) []ToolsHost) error {
	a.files.Lock()
	defer a.files.Unlock()
	list, err := readHosts()
	if err != nil {
		return err
	}
	return writeFile(hostsFile, change(list))
}

// NewHosts lists the names in the operator's SSH settings that are not tools
// hosts yet.
func (a *App) NewHosts() ([]string, error) {
	known, err := a.Hosts()
	read := hosts.FromSettings
	if a.SSHNames != nil {
		read = a.SSHNames
	}
	return slices.DeleteFunc(slices.Clone(read()), func(n string) bool {
		return slices.ContainsFunc(known, func(h ToolsHost) bool { return h.Name == n })
	}), err
}

// HostUser is who ssh would sign in as.
func (a *App) HostUser(ctx context.Context, name string) string {
	if a.SSHUser != nil {
		return a.SSHUser(ctx, name)
	}
	r, err := hosts.Resolve(ctx, hosts.Host{Name: name})
	if err != nil {
		return ""
	}
	return r.User
}

// CheckHost refuses what cannot be the name of a host or a user.
func CheckHost(name, user string) error {
	return hosts.Host{Name: name, User: user}.Check()
}

// defaultHost is where the tools of a new workspace run. Empty means this
// computer.
func (a *App) defaultHost() string {
	list, _ := a.Hosts() // a problem shows in Settings, and tools then run here
	for _, h := range list {
		if h.Default {
			return h.Name
		}
	}
	return ""
}

// DefaultHost makes new workspaces use a host. Empty means this computer.
func (a *App) DefaultHost(name string) error {
	return a.changeHosts(func(list []ToolsHost) []ToolsHost {
		for i := range list {
			list[i].Default = list[i].Name == name
		}
		return list
	})
}

// RemoveHost forgets a host and its key. Nothing changes on the host itself.
func (a *App) RemoveHost(name string) error {
	list, err := a.Hosts()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(h ToolsHost) bool { return h.Name == name })
	if i < 0 {
		return nil
	}
	l, err := a.reach(hosts.Host{Name: name, User: list[i].User})
	if err != nil {
		return err
	}
	if err := errors.Join(l.Forget(), l.Close()); err != nil {
		return err
	}
	return a.changeHosts(func(list []ToolsHost) []ToolsHost {
		return slices.DeleteFunc(list, func(h ToolsHost) bool { return h.Name == name })
	})
}

// Away is how long tools on a remote host go on without Rogue, in minutes: 0 for
// the usual 30, and -1 until they end.
func (a *App) Away() int {
	var s settings
	_ = readFile(settingsFile, &s)
	return s.Away
}

// SetAway changes that for tools that start from now on.
func (a *App) SetAway(minutes int) error {
	return a.set(func(s *settings) { s.Away = minutes })
}

func (a *App) away() engine.Away {
	n := a.Away()
	return engine.Away{For: time.Duration(max(0, n)) * time.Minute, Forever: n < 0}
}

// HostDraft is what was answered so far about a host that is being added.
type HostDraft struct {
	Name string `json:"name,omitempty"`
	User string `json:"user,omitempty"`
	Step string `json:"step,omitempty"`
}

const hostDraftFile = "new-host.json"

// LoadHostDraft returns the answers from an earlier time, if there are any.
func (a *App) LoadHostDraft() (d HostDraft, err error) {
	a.files.Lock()
	defer a.files.Unlock()
	err = readFile(hostDraftFile, &d)
	return d, err
}

// SaveHostDraft keeps the answers. An empty draft forgets them.
func (a *App) SaveHostDraft(d HostDraft) error {
	a.files.Lock()
	defer a.files.Unlock()
	return writeFile(hostDraftFile, d)
}

// NeedsPassword reports whether signing in failed because ssh was not allowed to
// ask for a password.
func NeedsPassword(err error) bool { return errors.Is(err, hosts.ErrSignIn) }

// HostSetup takes a host from its name to one that can run tools. Every step
// that may ask for a password needs the terminal to be free.
type HostSetup struct {
	a    *App
	host hosts.Host
	link HostLink
	key  hosts.Key
	prog hosts.Program
	Key  HostKey
	Now  HostReport
}

// HostKey is what a host showed to prove who it is.
type HostKey struct {
	Fingerprint, Kind string
	Known             bool // the operator's own SSH files hold it, or Rogue does
	Changed           bool
}

// HostReport is what Rogue found on a host.
type HostReport struct {
	Problem   string // why it cannot be used
	Install   bool   // the runner is missing
	Update    bool   // the runner is another one than this Rogue has
	Must      bool   // and cannot be used
	User      string
	System    string
	Address   string
	Tools     []string
	Encrypted string
	NoPass    bool // sudo asks for no password there
}

// SetUpHost begins with a host. Close it afterwards.
func (a *App) SetUpHost(name, user string) (*HostSetup, error) {
	h := hosts.Host{Name: name, User: user}
	l, err := a.reach(h)
	if err != nil {
		return nil, err
	}
	return &HostSetup{a: a, host: h, link: l}, nil
}

// Name is the host's name.
func (s *HostSetup) Name() string { return s.host.Name }

// ReadKey asks the host for its key. Free says that the terminal is free, because
// a jump host may ask for a password.
func (s *HostSetup) ReadKey(ctx context.Context, free bool) error {
	var t *hosts.Terminal
	if free {
		t = theTerminal()
	}
	k, err := s.link.ReadKey(ctx, t)
	s.key, s.Key = k, HostKey{Fingerprint: k.Fingerprint, Kind: k.Kind, Known: k.Known, Changed: k.Changed}
	return err
}

// Confirm accepts the key that was shown, and from then on only that one.
func (s *HostSetup) Confirm() error { return s.link.Confirm(s.key) }

// SignIn signs in and looks at the host. It changes nothing there.
func (s *HostSetup) SignIn(ctx context.Context, free bool) error {
	var t *hosts.Terminal
	if free {
		t = theTerminal()
	}
	if err := s.link.SignIn(ctx, t); err != nil {
		return err
	}
	r, err := s.link.Look(ctx)
	if err != nil {
		return err
	}
	s.Now = HostReport{Problem: r.Problem(), User: r.User, System: r.System + " " + r.Kernel, Address: r.Address, Tools: r.Tools, Encrypted: r.Encrypted, NoPass: r.NoPass}
	if s.Now.Problem != "" {
		return nil
	}
	if s.prog, err = s.a.program(r.Arch); err != nil {
		if r.Messages == runner.Version {
			return nil // the one that is there works
		}
		return err
	}
	need := r.Needs(s.prog)
	s.Now.Install, s.Now.Must = need == hosts.Install, need == hosts.MustUpdate
	s.Now.Update = s.Now.Must || need == hosts.MayUpdate
	return nil
}

// Install puts the runner on the host. The operator must have said yes, and sudo
// asks for the password there.
func (s *HostSetup) Install(ctx context.Context) error {
	if err := s.link.Install(ctx, theTerminal(), s.prog); err != nil {
		return err
	}
	return s.SignIn(ctx, false)
}

// Save adds the host to the list, or saves what was found this time.
func (s *HostSetup) Save() error {
	return s.a.changeHosts(func(list []ToolsHost) []ToolsHost {
		i := slices.IndexFunc(list, func(h ToolsHost) bool { return h.Name == s.host.Name })
		if i < 0 {
			i, list = len(list), append(list, ToolsHost{Name: s.host.Name})
		}
		h := &list[i]
		h.User, h.Checked, h.Fingerprint = s.host.User, time.Now(), s.Key.Fingerprint
		h.Tools, h.Address, h.Encrypted = s.Now.Tools, s.Now.Address, s.Now.Encrypted
		return list
	})
}

// Close ends the connection.
func (s *HostSetup) Close() error { return s.link.Close() }

// WithHosts lets the engine use the tools hosts in the list. free says whether
// ssh and sudo may ask for a password at the terminal just now.
func (a *App) WithHosts(opts engine.Options, free func() bool) engine.Options {
	opts.Away, opts.Servers = a.away, serverList{a}
	opts.Host = func(name string) (*engine.Remote, error) {
		list, err := a.Hosts()
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(list, func(h ToolsHost) bool { return h.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("this workspace runs its tools on %s, which is not in your list of tools hosts any more. Add it again, or choose another one", name)
		}
		return a.remote(hosts.Host{Name: name, User: list[i].User}, free), nil
	}
	return opts
}

func (a *App) remote(h hosts.Host, free func() bool) *engine.Remote {
	terminal := func() *hosts.Terminal {
		if free() {
			return theTerminal()
		}
		return nil
	}
	// use signs in, and closes the connection again unless f finds a runner.
	use := func(ctx context.Context, f func(HostLink) (engine.RemoteRunner, error)) (engine.RemoteRunner, error) {
		l, err := a.reach(h)
		if err != nil {
			return nil, err
		}
		if err = l.SignIn(ctx, terminal()); err == nil {
			var r engine.RemoteRunner
			if r, err = f(l); err == nil {
				return &remoteRunner{r, l, terminal}, nil
			}
		}
		_ = l.Close()
		if errors.Is(err, hosts.ErrChangedKey) {
			err = fmt.Errorf("%w. Nothing was sent. If you know why, test the host in Settings, Tools hosts", err)
		}
		return nil, fmt.Errorf("%s: %w", h.Name, err)
	}
	return &engine.Remote{
		Name: h.Name, Stop: hosts.StopCommand(h),
		Join: func(ctx context.Context, workspace string, changed func(bool)) (engine.RemoteRunner, error) {
			return use(ctx, func(l HostLink) (engine.RemoteRunner, error) { return l.Join(ctx, workspace, changed) })
		},
		Launch: func(ctx context.Context, workspace string, changed func(bool)) (engine.RemoteRunner, error) {
			return use(ctx, func(l HostLink) (engine.RemoteRunner, error) {
				r, err := l.Join(ctx, workspace, changed)
				if !errors.Is(err, runner.ErrNone) {
					return r, err
				}
				if terminal() == nil {
					return nil, errors.New("the part that starts tools does not run there. Run the action again to start it")
				}
				if err := a.fit(ctx, l); err != nil {
					return nil, err
				}
				if err := l.Start(ctx, terminal(), workspace); err != nil {
					return nil, err
				}
				return l.Join(ctx, workspace, changed)
			})
		},
	}
}

// fit says why the runner of a host cannot be started as it is.
func (a *App) fit(ctx context.Context, l HostLink) error {
	r, err := l.Look(ctx)
	if err != nil {
		return err
	}
	if p := r.Problem(); p != "" {
		return errors.New(strings.TrimSuffix(p, "."))
	}
	if r.Installed == "" {
		return errors.New("the runner is not on it any more. Test the host in Settings, Tools hosts, to install it")
	}
	if r.Messages != runner.Version {
		return errors.New("its runner is from another version of Rogue. Test the host in Settings, Tools hosts, to update it")
	}
	return nil
}

// remoteRunner is a runner together with the connection it uses.
type remoteRunner struct {
	engine.RemoteRunner
	link     HostLink
	terminal func() *hosts.Terminal
}

func (r *remoteRunner) Close() error { return errors.Join(r.RemoteRunner.Close(), r.link.Close()) }

// Note says what the gateway changes on the host.
func (r *remoteRunner) Note() string {
	if n, ok := r.RemoteRunner.(interface{ Note() string }); ok {
		return n.Note()
	}
	return ""
}

const againTime = 30 * time.Second

// Again signs in once more after the connection was lost, which may need a
// password, and waits until the runner answers.
func (r *remoteRunner) Again(ctx context.Context) error {
	if err := r.link.SignIn(ctx, r.terminal()); err != nil {
		return err
	}
	if h, ok := r.RemoteRunner.(interface{ Hurry() }); ok {
		h.Hurry()
	}
	ctx, cancel := context.WithTimeout(ctx, againTime)
	defer cancel()
	for !r.Up() {
		select {
		case <-r.Gone():
			return nil // the engine starts a new one
		case <-ctx.Done():
			return cmp.Or(r.Trouble(), errors.New("the tools host does not answer"))
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

// HostState says where the tools of a workspace run, and whether Rogue can reach
// that just now.
type HostState struct {
	Name    string
	Remote  bool
	Problem string // why there is no connection, or empty
	Stop    string // the command that stops everything there, from any computer
}

// Host is the tools host of the workspace.
func (w *Workspace) Host() HostState {
	r := w.e.Remote()
	if r == nil {
		return HostState{Name: casefile.ThisComputer}
	}
	h := HostState{Name: r.Name, Remote: true, Stop: r.Stop}
	if err := w.e.Connection(); err != nil {
		h.Problem = err.Error()
	}
	return h
}

// HostQuestion is what the operator must agree to before the first tool runs on
// a remote host, or nothing.
func (w *Workspace) HostQuestion(ctx context.Context) (string, error) { return w.e.HostQuestion(ctx) }

// AgreeHost saves that agreement.
func (w *Workspace) AgreeHost(ctx context.Context) error { return w.e.AgreeHost(ctx) }

// UseHost changes where the tools run, from the next time the workspace opens.
// Empty means this computer.
func (w *Workspace) UseHost(ctx context.Context, name string) error { return w.e.UseHost(ctx, name) }

// Leaving counts the tools that go on when Rogue closes, and says how long.
func (w *Workspace) Leaving() (count int, most time.Duration, forever bool) {
	a := w.a.away()
	return len(w.e.Leaving()), cmp.Or(a.For, usualAway*time.Minute), a.Forever
}

const usualAway = 30 // minutes

// ExplainStart says why the terminal is about to ask for a password.
func (w *Workspace) ExplainStart(out io.Writer) {
	if r := w.e.Remote(); r != nil {
		fmt.Fprintf(out, "\nConnecting to %s. If SSH or sudo needs a password, it asks you itself. Rogue never sees it.\n", r.Name)
		return
	}
	w.a.ExplainSudo(out)
}
