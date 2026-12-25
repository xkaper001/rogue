package runner

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

// VPN asks the runner to connect the workspace's VPN.
type VPN struct {
	Profile vpn.Profile `json:"profile"`
	Secrets vpn.Secrets `json:"secrets,omitempty"`
	// Servers are the addresses of Profile.Servers, in the same order. Rogue looks
	// them up, so that the runner never has to.
	Servers []netip.AddrPort `json:"servers"`
	// Names are the name servers to ask through the tunnel, if the operator chose
	// any.
	Names []netip.Addr `json:"names,omitempty"`
}

func (v *VPN) check() error {
	if v == nil {
		return errors.New("there is no VPN profile")
	}
	if err := v.Profile.Check(); err != nil {
		return err
	}
	if len(v.Servers) != len(v.Profile.Servers) || len(v.Names) > 3 {
		return errors.New("the VPN's servers make no sense")
	}
	good := func(a netip.Addr) bool {
		return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback()
	}
	for _, s := range v.Servers {
		if !good(s.Addr()) || s.Port() == 0 {
			return errors.New("the address of the VPN's server makes no sense")
		}
	}
	for _, a := range v.Names {
		if !good(a) {
			return errors.New("the address of the VPN's name server makes no sense")
		}
	}
	if name := v.Profile.Missing(v.Secrets); name != "" {
		return errors.New("the VPN needs its " + strings.ReplaceAll(name, "-", " "))
	}
	for _, s := range v.Secrets {
		if len(s) > vpn.MaxFile || strings.ContainsRune(s, 0) {
			return errors.New("a key of the VPN makes no sense")
		}
	}
	for _, name := range []string{vpn.User, vpn.Password} {
		if strings.ContainsAny(v.Secrets[name], "\r\n") {
			return errors.New("the user name or password holds more than one line")
		}
	}
	return nil
}

// What a VPN is doing.
const (
	VPNOff        = "off"
	VPNConnecting = "connecting"
	VPNUp         = "up"
	VPNRetrying   = "retrying" // it was up, and tries to come back
	VPNDown       = "down"     // it gave up. Reason says why
)

// VPNState is how a workspace's VPN is doing.
type VPNState struct {
	State     string         `json:"state"`
	Since     time.Time      `json:"since,omitzero"`
	Reason    string         `json:"reason,omitempty"`
	Login     bool           `json:"login,omitempty"`     // the server did not take the login
	Addresses []netip.Addr   `json:"addresses,omitempty"` // of this side
	Reaches   []netip.Prefix `json:"reaches,omitempty"`   // what the server says. Never scope
	Names     []netip.Addr   `json:"names,omitempty"`     // name servers it offers. Not used unless chosen
	Log       []string       `json:"log,omitempty"`       // the last lines of the program
}

// How long a VPN is given. After the first two it stops, and the operator
// decides.
var (
	firstTry  = 2 * time.Minute
	laterTry  = 10 * time.Minute
	logLength = 60
)

var errLogin = errors.New("the server did not accept the user name or password")

// tunnel is the runner's side of the workspace's VPN.
type tunnel struct {
	// drive keeps the VPN up until its context ends or there is no hope, and says
	// what it is doing. Nil where there is no gateway.
	drive func(ctx context.Context, v *VPN, say func(VPNState)) error

	changing sync.Mutex // held while it starts or stops
	stop     context.CancelFunc
	done     chan struct{}

	mu    sync.Mutex
	state VPNState
}

func (t *tunnel) now() *VPNState {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.state
	if st.State == "" {
		st.State = VPNOff
	}
	return &st
}

// startVPN connects a VPN, in place of any other.
func (s *server) startVPN(v *VPN) error {
	refuse := func(err error) error {
		return s.tell(Message{Type: "vpn_state", VPN: &VPNState{State: VPNDown, Since: time.Now(), Reason: err.Error()}})
	}
	if err := v.check(); err != nil {
		return refuse(err)
	}
	if s.gate == nil || s.vpn.drive == nil {
		return refuse(errors.New("a VPN runs inside the gateway, which is not running: " + s.noGate))
	}
	s.mu.Lock()
	stopped := s.stopped
	s.mu.Unlock()
	if stopped {
		return refuse(errors.New("everything was stopped on the tools host"))
	}
	s.stopVPN()
	s.vpn.changing.Lock()
	defer s.vpn.changing.Unlock()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.vpn.stop, s.vpn.done = stop, done
	s.setVPN(VPNState{State: VPNConnecting})
	go func() {
		defer close(done)
		err := s.vpn.drive(ctx, v, s.setVPN)
		last := s.vpn.now()
		if ctx.Err() != nil {
			s.setVPN(VPNState{State: VPNOff})
			return
		}
		reason := "its program ended"
		if err != nil {
			reason = err.Error()
		}
		s.setVPN(VPNState{State: VPNDown, Reason: reason, Login: errors.Is(err, errLogin), Log: last.Log})
	}()
	return nil
}

// stopVPN returns once the tunnel is gone.
func (s *server) stopVPN() {
	s.vpn.changing.Lock()
	defer s.vpn.changing.Unlock()
	if s.vpn.stop != nil {
		s.vpn.stop()
		<-s.vpn.done
		s.vpn.stop = nil
	}
}

// setVPN notes how the VPN is doing. When it drops, everything that relies on it
// stops: what a tool reports from then on would be wrong.
func (s *server) setVPN(st VPNState) {
	s.vpn.mu.Lock()
	was := s.vpn.state.State
	if st.State != was {
		st.Since = time.Now()
	} else {
		st.Since = s.vpn.state.Since
	}
	s.vpn.state = st
	s.vpn.mu.Unlock()
	if was == VPNUp && st.State != VPNUp && s.vpnMissing() {
		s.mu.Lock()
		for _, a := range s.actions {
			if a.reaches && a.cancel != nil {
				a.cancel(stopReason(NoVPN))
			}
		}
		s.mu.Unlock()
	}
	_ = s.tell(Message{Type: "vpn_state", VPN: s.vpn.now()})
}

// vpnMissing reports whether tools may use only the VPN, and it is not up. The
// gateway lets nothing out then either way.
func (s *server) vpnMissing() bool {
	s.allowing.Lock()
	only := s.onlyVPN
	s.allowing.Unlock()
	return only && s.vpn.now().State != VPNUp
}

const lookingUp = "looked_up "

// lookUp answers what a name leads to, as seen through the VPN.
func (s *server) lookUp(name string) {
	go func() {
		m := Message{Type: lookingUp + name}
		if len(name) > 253 || s.gate == nil {
			m = Message{Type: "error", Code: "refused", Text: "this name cannot be looked up here"}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if l, err := s.gate.LookUp(ctx, name); err != nil {
				m.Code, m.Text = "names", err.Error()
			} else {
				m.Lookup = &l
			}
		}
		_ = s.tell(m)
	}()
}

// Lookup asks the tools host for the addresses of a name.
func (c *Client) Lookup(ctx context.Context, name string) (scope.Lookup, error) {
	m, err := c.request(ctx, lookingUp+name, Message{Type: "lookup", Text: name})
	if err != nil {
		return scope.Lookup{}, err
	}
	if m.Code != "" || m.Lookup == nil {
		return scope.Lookup{}, &Error{m.Code, cmp.Or(m.Text, "the tools host gave no answer")}
	}
	return *m.Lookup, nil
}

// Connect asks for the VPN to be connected. What becomes of it arrives through
// WatchVPN.
func (c *Client) Connect(v VPN) error { return c.send(Message{Type: "vpn_start", Connect: &v}) }

// Disconnect asks for the VPN to be stopped.
func (c *Client) Disconnect() error { return c.send(Message{Type: "vpn_stop"}) }

// VPN is how the VPN was doing when the runner last said so.
func (c *Client) VPN() VPNState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vpn
}

// WatchVPN calls f with every change from now on. f must not wait for the
// runner.
func (c *Client) WatchVPN(f func(VPNState)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onVPN = f
}

func (c *Client) heardVPN(st *VPNState) {
	if st == nil {
		return
	}
	got := *st
	got.Reason, got.Log = tidyText(got.Reason), slices.Clone(got.Log)
	for i := range got.Log {
		got.Log[i] = tidyText(got.Log[i])
	}
	c.mu.Lock()
	c.vpn = got
	f := c.onVPN
	c.mu.Unlock()
	if f != nil {
		f(got)
	}
}

// tidyText keeps what a program said from controlling the terminal.
func tidyText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:400], "") + "…"
	}
	return s
}

// patience says when to stop trying.
type patience struct {
	limit time.Duration
	down  time.Time // since when, or zero
}

func newPatience() *patience { return &patience{firstTry, time.Now()} }

// next notes whether the tunnel works, and reports whether that changed st.
func (p *patience) next(st *VPNState, up bool) bool {
	was := st.State
	switch {
	case up:
		st.State, p.down = VPNUp, time.Time{}
	case was == VPNUp:
		st.State, p.down, p.limit = VPNRetrying, time.Now(), laterTry
	}
	return st.State != was
}

func (p *patience) over() bool { return !p.down.IsZero() && since(p.down, time.Now()) > p.limit }

var (
	pushedLine  = regexp.MustCompile(`PUSH: Received control message: '(PUSH_REPLY.*)'`)
	refusedLine = regexp.MustCompile(`AUTH: Received control message: AUTH_FAILED(,CRV1)?`)
	problemLine = regexp.MustCompile(`(?i)error|failed|cannot|refused|timeout|unreachable`)
)

// followOpenVPN reads what OpenVPN says until it ends.
func followOpenVPN(ctx context.Context, lines <-chan string, say func(VPNState), connected func(*VPNState) error) error {
	st := VPNState{State: VPNConnecting}
	var pushed vpn.Pushed
	problem, fresh := "", true
	p := newPatience()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if p.over() {
				return errors.New(cmp.Or(problem, "the server did not answer"))
			}
			continue
		case line, more := <-lines:
			if !more {
				return errors.New(cmp.Or(problem, "OpenVPN ended"))
			}
			if st.Log = append(st.Log, line); len(st.Log) > logLength {
				st.Log = st.Log[1:]
			}
			if m := refusedLine.FindStringSubmatch(line); m != nil {
				if m[1] != "" {
					return errors.New("the server asks for a one-time code, which Rogue cannot give it yet")
				}
				return errLogin
			}
			if m := pushedLine.FindStringSubmatch(line); m != nil {
				if fresh {
					pushed, fresh = vpn.Pushed{}, false
				}
				more := vpn.ReadPushed(m[1])
				pushed.Addresses = append(pushed.Addresses, more.Addresses...)
				pushed.Routes = append(pushed.Routes, more.Routes...)
				pushed.Names = append(pushed.Names, more.Names...)
				continue
			}
			switch {
			case strings.Contains(line, "Initialization Sequence Completed"):
				if len(pushed.Addresses) == 0 {
					return errors.New("the server gave this side no address")
				}
				st.Addresses, st.Reaches, st.Names = pushed.Addresses, pushed.Routes, pushed.Names
				if err := connected(&st); err != nil {
					return err
				}
				problem, fresh = "", true
				p.next(&st, true)
				say(st)
			case strings.Contains(line, "process restarting"):
				fresh = true
				if p.next(&st, false) {
					say(st)
				}
			case problemLine.MatchString(line):
				problem = line
			}
		}
	}
}
