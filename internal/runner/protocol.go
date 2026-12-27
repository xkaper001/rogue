// Package runner starts tools for Rogue on the tools host, each as its own user.
//
// It is the only part of Rogue that runs as root, so it does as little as it
// can and treats every message as hostile. The messages are described in
// docs/12-runner-protocol.md.
package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
)

// Version is the version of the messages. Both sides must match.
const Version = 5

const (
	maxMessage = 8 << 20
	pieceSize  = 64 << 10
)

// Message is one line in either direction. Each type uses some of the fields.
type Message struct {
	Type   string `json:"type"`
	Action string `json:"action,omitempty"`

	// hello
	Version   int          `json:"version,omitempty"`
	Workspace string       `json:"workspace,omitempty"`
	Gateway   bool         `json:"gateway,omitempty"`
	Now       time.Time    `json:"now,omitzero"`        // the clock of the tools host
	Addresses []netip.Addr `json:"addresses,omitempty"` // of the tools host
	Allowed   int64        `json:"allowed,omitempty"`   // the number of the list in force

	Allow *Allow `json:"allow,omitempty"`

	Connect *VPN      `json:"connect,omitempty"` // vpn_start
	VPN     *VPNState `json:"vpn,omitempty"`     // vpn_state and hello

	Lookup *scope.Lookup `json:"lookup,omitempty"` // looked_up

	Start *Start     `json:"start,omitempty"`
	Tool  *Tool      `json:"tool,omitempty"`  // started
	Tools []Tool     `json:"tools,omitempty"` // inventory
	Known []Finished `json:"known,omitempty"` // status

	// output and fetch
	Stream   string `json:"stream,omitempty"`
	Position int64  `json:"position,omitempty"`
	Data     []byte `json:"data,omitempty"`

	// blocked
	Blocked []gateway.Blocked `json:"blocked,omitempty"`
	More    bool              `json:"more,omitempty"` // than fits in the list

	End *End `json:"end,omitempty"`

	Count int `json:"count,omitempty"` // proxy_more

	Code string `json:"code,omitempty"` // error
	Text string `json:"text,omitempty"`
}

// Allow says what may pass the gateway, for everything in the workspace.
type Allow struct {
	// Number grows with every change. An older list never replaces a newer one.
	Number int64         `json:"number"`
	Scope  scope.Gateway `json:"scope"`
}

// Start asks the runner to run one action.
type Start struct {
	Argv  []string          `json:"argv"`
	Files map[string][]byte `json:"files,omitempty"` // put in the folder the tool runs in
	Env   map[string]string `json:"env,omitempty"`
	// Unprotected must be set to run without the gateway. Rogue sets it only
	// when the operator allowed that.
	Unprotected bool   `json:"unprotected"`
	Allow       *Allow `json:"allow,omitempty"` // loaded before the tool starts
	// Rate is how many packets a second the tool may send. Packets of a
	// connection that is already open count for a tenth.
	Rate       int           `json:"rate,omitempty"`
	RawSockets bool          `json:"raw_sockets,omitempty"` // Linux only
	TimeLimit  time.Duration `json:"time_limit"`
	EndsAt     time.Time     `json:"ends_at,omitzero"` // whichever comes first wins
	// Away is how long the tool may go on without a connection to Rogue. Zero
	// means the usual time.
	Away      time.Duration `json:"away,omitempty"`
	LetFinish bool          `json:"let_finish,omitempty"` // however long Rogue is away
}

// Tool is a program on the tools host.
type Tool struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Version string `json:"version,omitempty"`
}

// The streams of a tool.
const (
	Stdout = "stdout"
	Stderr = "stderr"
)

// Why an action ended.
const (
	Exited      = "exited"
	TimedOut    = "time_limit"
	Cancelled   = "cancelled"
	TooMuch     = "too_much_output"
	SaveFailed  = "disk"
	NoGateway   = "gateway" // it stopped working
	NoVPN       = "vpn"     // it dropped
	Alone       = "disconnected"
	Stopped     = "stopped"     // by the emergency stop
	Interrupted = "interrupted" // the runner or its host stopped
	BrokeRules  = "broke_rules" // Rogue sent more than the proxy may hold
)

// End says how an action ended.
type End struct {
	Reason string          `json:"reason"`
	Exit   int             `json:"exit"` // -1 if a signal ended it
	Output map[string]Sums `json:"output"`
	// Found holds the addresses that the names a tool looked up led to.
	Found []gateway.Found `json:"found,omitempty"`

	// What the gateway stopped comes in messages of its own, before this one.
	Blocked     []gateway.Blocked `json:"-"`
	MoreBlocked bool              `json:"-"`
}

// Sums lets Rogue check that it has all of a stream.
type Sums struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Finished is an action the runner has seen.
type Finished struct {
	Action string `json:"action"`
	End    *End   `json:"end,omitempty"` // nil while it runs
}

var (
	workspaceID = regexp.MustCompile(`^[a-z0-9]{16,64}$`)
	actionID    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	fileName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	envName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
	reserved    = regexp.MustCompile(`^(PATH|HOME|TMPDIR|SHELLOPTS|BASHOPTS|BASH_.*|ENV|IFS|PS4|LD_.*|DYLD_.*|GCONV_PATH|PYTHON.*|RUBY.*|PERL.*|NMAP.*)$`)
	maxLength   = 24 * time.Hour
)

// check refuses anything malformed before the runner acts on it.
const maxRate = 300 // the most a whole workspace may send

func (s *Start) check() error {
	switch {
	case s == nil || len(s.Argv) == 0 || len(s.Argv) > 10000:
		return errors.New("there is no command")
	case strings.ContainsRune(s.Argv[0], '/') || !fileName.MatchString(s.Argv[0]):
		return errors.New("name the program without a path")
	}
	if err := s.limits(); err != nil {
		return err
	}
	for _, a := range s.Argv {
		if strings.ContainsRune(a, 0) {
			return errors.New("the command holds a hidden character")
		}
	}
	for name := range s.Files {
		if !fileName.MatchString(name) {
			return fmt.Errorf("%q is not a plain file name", name)
		}
	}
	for name, value := range s.Env {
		if !envName.MatchString(name) || reserved.MatchString(name) || strings.ContainsRune(value, 0) {
			return fmt.Errorf("the variable %q may not be set", name)
		}
	}
	return nil
}

// limits checks the numbers.
func (s *Start) limits() error {
	switch {
	case s.TimeLimit <= 0 || s.TimeLimit > maxLength:
		return errors.New("the time limit is missing or too long")
	case s.Away < 0 || s.Away > maxLength:
		return errors.New("the time it may go on alone makes no sense")
	case s.Rate < 0 || s.Rate > maxRate:
		return errors.New("the traffic limit makes no sense")
	case len(s.Files) > 16 || len(s.Env) > 64:
		return errors.New("there are too many files or variables")
	}
	return nil
}

// link sends and receives messages, one JSON object on each line.
type link struct {
	mu  sync.Mutex
	out io.Writer
	in  *lineReader

	closer func() error
}

func (l *link) close() {
	if l.closer != nil {
		_ = l.closer()
	}
}

func newLink(in io.Reader, out io.Writer) *link { return &link{out: out, in: &lineReader{r: in}} }

func (l *link) send(m Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.out.Write(append(b, '\n'))
	return err
}

func (l *link) receive() (Message, error) {
	line, err := l.in.next()
	if err != nil {
		return Message{}, err
	}
	var m Message
	d := json.NewDecoder(strings.NewReader(string(line)))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return Message{}, fmt.Errorf("a message could not be read: %w", err)
	}
	if d.More() {
		return Message{}, errors.New("a message holds more than one object")
	}
	return m, nil
}

// lineReader never keeps more than one message in memory.
type lineReader struct {
	r   io.Reader
	buf []byte
}

func (l *lineReader) next() ([]byte, error) {
	seen := 0
	for {
		for i := seen; i < len(l.buf); i++ {
			if l.buf[i] == '\n' {
				line := l.buf[:i:i]
				l.buf = l.buf[i+1:]
				return line, nil
			}
		}
		if seen = len(l.buf); seen > maxMessage {
			return nil, errors.New("a message is too long")
		}
		chunk := make([]byte, 32<<10)
		n, err := l.r.Read(chunk)
		l.buf = append(l.buf, chunk[:n]...)
		if n == 0 && err != nil {
			if err == io.EOF && len(l.buf) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}
