// Package vpn reads VPN profiles. A profile often comes from someone else, and
// OpenVPN and wg-quick would run the programs it names as root. So nothing of the
// file is kept as it is: Read takes out what is on a short list, and the config
// for the program is written afresh from that. It has no input or output.
package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

// Kind is a kind of VPN.
type Kind string

// The kinds.
const (
	WireGuard Kind = "wireguard"
	OpenVPN   Kind = "openvpn"
)

func (k Kind) String() string {
	if k == WireGuard {
		return "WireGuard"
	}
	return "OpenVPN"
}

// Program is the program on the tools host that this kind needs.
func (k Kind) Program() string {
	if k == WireGuard {
		return "wg"
	}
	return "openvpn"
}

// MaxFile is the largest profile or certificate that is read.
const MaxFile = 1 << 20

const maxEntries = 500

// Server is where a VPN connects to.
type Server struct {
	Host string `json:"host"` // a name or an address
	Port uint16 `json:"port"`
	TCP  bool   `json:"tcp,omitempty"`
}

func (s Server) String() string {
	how := "UDP"
	if s.TCP {
		how = "TCP"
	}
	return fmt.Sprintf("%s, port %d, %s", s.Host, s.Port, how)
}

// Peer is the other side of a WireGuard tunnel.
type Peer struct {
	PublicKey string         `json:"public_key"`
	Allowed   []netip.Prefix `json:"allowed"`
	Server    int            `json:"server"` // its place in Servers
	Shared    bool           `json:"shared,omitempty"`
}

// Profile is what Rogue keeps of a profile. It holds no secrets.
type Profile struct {
	Kind    Kind     `json:"kind"`
	Servers []Server `json:"servers"`
	// Routes and Names are only what the file says. They are never scope.
	Routes []netip.Prefix `json:"routes,omitempty"`
	Names  []netip.Addr   `json:"names,omitempty"` // name servers
	MTU    int            `json:"mtu,omitempty"`   // 0 for the usual size
	Login  bool           `json:"login,omitempty"` // it needs a user name and password
	// Secret names what else is kept in the keychain.
	Secret []string `json:"secret,omitempty"`

	Options [][]string        `json:"options,omitempty"` // OpenVPN
	Blocks  map[string]string `json:"blocks,omitempty"`  // OpenVPN: certificates

	Addresses []netip.Prefix `json:"addresses,omitempty"` // WireGuard
	Peers     []Peer         `json:"peers,omitempty"`     // WireGuard
}

// The names of secrets. A WireGuard shared key has the number of its peer
// behind it.
const (
	PrivateKey = "private-key"
	SharedKey  = "shared-key-"
	User       = "user"
	Password   = "password"
)

// Secrets are the parts of a profile that belong in the keychain, by name.
type Secrets map[string]string

// Removed is a line that was left out.
type Removed struct {
	Line string
	Runs bool // it could run a program
}

// Found is what Read makes of a file.
type Found struct {
	Profile Profile
	Secrets Secrets
	Removed []Removed
}

// Read takes a profile apart. beside reads a file from the profile's own folder.
func Read(text []byte, beside func(name string) ([]byte, error)) (*Found, error) {
	if len(text) > MaxFile {
		return nil, errors.New("this file is too large for a VPN profile")
	}
	s := strings.ReplaceAll(strings.TrimPrefix(string(text), "\ufeff"), "\r\n", "\n")
	for _, r := range s {
		if r < ' ' && r != '\n' && r != '\t' || r == 0x7f {
			return nil, errors.New("this is not a VPN profile: it holds more than text")
		}
	}
	f := &Found{Secrets: Secrets{}}
	var err error
	if wgSection.MatchString(s) {
		err = f.readWireGuard(s)
	} else {
		err = f.readOpenVPN(s, beside)
	}
	if err != nil {
		return nil, err
	}
	return f, f.Profile.Check()
}

func (f *Found) remove(line string, runs bool) {
	line = strings.TrimSpace(line)
	if r := []rune(line); len(r) > 100 {
		line = string(r[:99]) + "…"
	}
	f.Removed = append(f.Removed, Removed{line, runs})
}

func (f *Found) secret(name, value string) {
	f.Secrets[name] = value
	f.Profile.Secret = append(f.Profile.Secret, name)
}

// Check refuses a profile that Read would not have made. The runner uses it,
// because it cannot know who sent the profile.
func (p Profile) Check() error {
	if len(p.Servers) == 0 {
		return errors.New("the profile names no server to connect to")
	}
	if len(p.Servers) > 64 || len(p.Routes) > maxEntries || len(p.Names) > 8 || len(p.Peers) > 64 || len(p.Addresses) > 16 || len(p.Options) > maxEntries {
		return errors.New("the profile holds too much")
	}
	for _, s := range p.Servers {
		if _, err := netip.ParseAddr(s.Host); err != nil {
			if _, err := scope.ParseHost(s.Host); err != nil {
				return fmt.Errorf("%q is not the address of a server", s.Host)
			}
		}
		if s.Port == 0 {
			return errors.New("the profile names a server without a port")
		}
	}
	if p.MTU != 0 && (p.MTU < 576 || p.MTU > 1500) {
		return errors.New("the packet size in the profile makes no sense")
	}
	for _, a := range p.Names {
		if !plain(a) {
			return errors.New("the profile names a name server that makes no sense")
		}
	}
	for _, r := range p.Routes {
		if !r.IsValid() {
			return errors.New("the profile holds a route that makes no sense")
		}
	}
	switch p.Kind {
	case WireGuard:
		return p.checkWireGuard()
	case OpenVPN:
		return p.checkOpenVPN()
	}
	return errors.New("this kind of VPN is not known")
}

func plain(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast()
}

// Missing names the first secret that is not there, or nothing.
func (p Profile) Missing(s Secrets) string {
	need := slices.Clone(p.Secret)
	if p.Login {
		need = append(need, User, Password)
	}
	for _, name := range need {
		if s[name] == "" {
			return name
		}
	}
	return ""
}

func port(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a port", s)
	}
	return uint16(n), nil
}

var wgSection = regexp.MustCompile(`(?im)^[ \t]*\[interface\]`)
