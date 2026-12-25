package vpn

import (
	"cmp"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// rule is what an accepted option may look like.
type rule struct {
	least, most int // arguments
	form        *regexp.Regexp
}

var (
	number = regexp.MustCompile(`^[0-9]{1,10}$`)
	word   = regexp.MustCompile(`^[A-Za-z0-9._:+@-]{1,200}$`)
	list   = regexp.MustCompile(`^[A-Za-z0-9._:+@?!=-]{1,1000}$`)
	// phrase has nothing that ends or escapes a quoted argument.
	phrase = regexp.MustCompile(`^[A-Za-z0-9 ._:+@,=/*()'&-]{1,500}$`)
)

// accepted is every option that is passed on. None of them names a file, runs a
// program, or changes the computer.
var accepted = map[string]rule{
	"client": {0, 0, nil}, "tls-client": {0, 0, nil}, "pull": {0, 0, nil}, "float": {0, 0, nil},
	"remote-random": {0, 0, nil}, "ncp-disable": {0, 0, nil}, "mute-replay-warnings": {0, 0, nil},
	"cipher": {1, 1, word}, "auth": {1, 1, word}, "data-ciphers": {1, 1, list}, "ncp-ciphers": {1, 1, list}, "data-ciphers-fallback": {1, 1, word},
	"comp-lzo": {0, 1, word}, "compress": {0, 1, word}, "allow-compression": {1, 1, word},
	"key-direction": {1, 1, number}, "remote-cert-tls": {1, 1, word}, "ns-cert-type": {1, 1, word}, "remote-cert-ku": {0, 8, word}, "remote-cert-eku": {1, 1, phrase},
	"verify-x509-name": {1, 2, phrase}, "verify-hash": {1, 2, word},
	"tls-version-min": {1, 2, word}, "tls-version-max": {1, 1, word}, "tls-cipher": {1, 1, list}, "tls-ciphersuites": {1, 1, list}, "tls-cert-profile": {1, 1, word}, "tls-groups": {1, 1, list}, "ecdh-curve": {1, 1, word},
	"reneg-sec": {1, 2, number}, "reneg-bytes": {1, 1, number}, "reneg-pkts": {1, 1, number}, "hand-window": {1, 1, number}, "tran-window": {1, 1, number}, "replay-window": {1, 2, number},
	"link-mtu": {1, 1, number}, "fragment": {1, 1, number}, "mssfix": {0, 1, number}, "sndbuf": {1, 1, number}, "rcvbuf": {1, 1, number},
	"ping": {1, 1, number}, "ping-restart": {1, 1, number}, "keepalive": {2, 2, number}, "explicit-exit-notify": {0, 1, number},
	"connect-timeout": {1, 1, number}, "server-poll-timeout": {1, 1, number}, "key-method": {1, 1, number}, "topology": {1, 1, word},
}

// own is what Rogue sets itself, or has no use for because Rogue makes the
// network device and its routes.
var own = []string{"dev-type", "nobind", "bind", "lport", "local", "port", "rport", "proto", "proto-force", "persist-key", "persist-tun", "persist-remote-ip", "persist-local-ip",
	"resolv-retry", "connect-retry", "connect-retry-max", "verb", "mute", "auth-nocache", "auth-retry", "user", "group", "redirect-gateway", "redirect-private", "route-nopull", "route-metric",
	"route-delay", "route-gateway", "route-method", "block-outside-dns", "register-dns", "setenv", "setenv-safe", "ignore-unknown-option", "disable-dco", "tun-ipv6"}

// programs could run something, or load code.
var programs = []string{"up", "down", "down-pre", "up-delay", "up-restart", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify", "client-connect",
	"client-disconnect", "learn-address", "plugin", "script-security", "iproute", "engine", "providers", "tls-export-cert", "tls-crypt-v2-verify", "dns-updown"}

// needed are options that a profile cannot work without, and that Rogue does not
// have.
var needed = map[string]string{
	"secret":     "it uses one fixed key and no certificates, which OpenVPN itself gives up",
	"http-proxy": "it connects through a proxy", "socks-proxy": "it connects through a proxy",
	"pkcs12": "its key is in a PKCS #12 file. Ask for a profile with the key and certificates as text", "pkcs11-id": "its key is on a smart card", "pkcs11-providers": "its key is on a smart card",
	"cryptoapicert": "its key is in the keychain of a Windows computer", "management-external-key": "its key is in another program",
	"server": "it is for the server, not for you", "tls-server": "it is for the server, not for you", "server-bridge": "it is for the server, not for you",
	"askpass": "its key is protected with a password. Ask for one that is not: Rogue keeps it in the keychain",
}

// files are options whose argument is a file, and what must be in it.
var files = map[string]string{"ca": "CERTIFICATE", "cert": "CERTIFICATE", "extra-certs": "CERTIFICATE", "crl-verify": "X509 CRL",
	"key": " KEY", "tls-auth": "OpenVPN Static key V1", "tls-crypt": "OpenVPN Static key V1", "tls-crypt-v2": "OpenVPN tls-crypt-v2 client key"}

func secretFile(name string) bool {
	return name == "key" || strings.HasPrefix(name, "tls-")
}

func (f *Found) readOpenVPN(text string, beside func(string) ([]byte, error)) error {
	p := &f.Profile
	p.Kind = OpenVPN
	lines := strings.Split(text, "\n")
	tun, usualPort, usualTCP := false, uint16(1194), false
	type remote struct{ args []string }
	var remotes []remote
	// Options inside <connection> belong to the servers in it.
	inside := false
	var innerTCP *bool
	var innerPort uint16
	first := 0
	for i := 0; i < len(lines); i++ {
		args, err := split(lines[i])
		if err != nil {
			return err
		}
		if len(args) == 0 {
			continue
		}
		name := strings.TrimPrefix(args[0], "--")
		args = args[1:]
		if name == "setenv" && len(args) > 1 && args[0] == "opt" { // optional for older versions
			name, args = args[1], args[2:]
		}
		switch name {
		case "<connection>":
			inside, innerTCP, innerPort, first = true, nil, 0, len(remotes)
			continue
		case "</connection>":
			for j := first; j < len(remotes); j++ {
				r := &remotes[j]
				if len(r.args) == 1 && (innerPort != 0 || innerTCP != nil) {
					r.args = append(r.args, strconv.Itoa(int(cmp.Or(innerPort, usualPort))))
				}
				if len(r.args) == 2 && innerTCP != nil {
					r.args = append(r.args, map[bool]string{true: "tcp", false: "udp"}[*innerTCP])
				}
			}
			inside = false
			continue
		}
		content, isBlock := "", false
		if m := blockStart.FindStringSubmatch(name); m != nil {
			name, isBlock = m[1], true
			end := slices.IndexFunc(lines[i:], func(l string) bool { return strings.TrimSpace(l) == "</"+name+">" })
			if end < 0 {
				return fmt.Errorf("the profile ends in the middle of <%s>", name)
			}
			content = strings.Join(lines[i+1:i+end], "\n")
			i += end
		}
		if why := needed[name]; why != "" {
			return errors.New("this profile cannot be used here: " + why)
		}
		switch {
		case files[name] != "":
			if !isBlock {
				if len(args) == 0 {
					return fmt.Errorf("the profile does not say which file holds its %s", name)
				}
				if content, err = fetch(args[0], beside); err != nil {
					return err
				}
				if name == "tls-auth" && len(args) > 1 {
					p.Options = append(p.Options, []string{"key-direction", args[1]})
				}
			}
			good, err := armoured(content, files[name])
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if secretFile(name) {
				if f.Secrets[name] != "" {
					return fmt.Errorf("the profile holds two entries for %s", name)
				}
				f.secret(name, good)
			} else {
				if p.Blocks == nil {
					p.Blocks = map[string]string{}
				}
				p.Blocks[name] += good
			}
		case name == "auth-user-pass":
			p.Login = true
			if !isBlock && len(args) > 0 {
				if content, err = fetch(args[0], beside); err != nil {
					f.remove("auth-user-pass "+args[0], false) // it is asked for instead
					continue
				}
			}
			if user, password, ok := strings.Cut(strings.TrimSpace(content), "\n"); ok {
				f.Secrets[User], f.Secrets[Password] = strings.TrimSpace(user), strings.TrimSpace(password)
			}
		case isBlock:
			f.remove("<"+name+">", slices.Contains(programs, name))
		case name == "dev":
			if len(args) != 1 || !strings.HasPrefix(args[0], "tun") {
				return errors.New("this profile cannot be used here: it joins two networks (tap) instead of passing on addresses (tun)")
			}
			tun = true
		case name == "dev-type" && !slices.Equal(args, []string{"tun"}), name == "mode" && !slices.Equal(args, []string{"p2p"}):
			return errors.New("this profile cannot be used here: it joins two networks (tap), or is for the server")
		case name == "remote":
			if len(args) == 0 || len(args) > 3 {
				return errors.New("the profile names a server that makes no sense")
			}
			remotes = append(remotes, remote{args})
		case name == "proto" || name == "port" || name == "rport":
			if len(args) != 1 {
				return fmt.Errorf("%q makes no sense", lines[i])
			}
			if name == "proto" {
				tcp := strings.HasPrefix(args[0], "tcp")
				if inside {
					innerTCP = &tcp
				} else {
					usualTCP = tcp
				}
				continue
			}
			n, err := port(args[0])
			if err != nil {
				return err
			}
			if inside {
				innerPort = n
			} else {
				usualPort = n
			}
		case name == "tun-mtu":
			if len(args) == 0 {
				return errors.New("the packet size in the profile makes no sense")
			}
			if p.MTU, err = strconv.Atoi(args[0]); err != nil {
				return errors.New("the packet size in the profile makes no sense")
			}
			p.MTU = min(p.MTU, 1500)
		case name == "route":
			if r, ok := route(args); ok {
				p.Routes = append(p.Routes, r)
			}
		case name == "route-ipv6":
			if len(args) > 0 {
				if r, err := netip.ParsePrefix(args[0]); err == nil {
					p.Routes = append(p.Routes, r)
				}
			}
		case name == "dhcp-option":
			if a, ok := nameServer(args); ok {
				p.Names = append(p.Names, a)
			} else {
				f.remove(lines[i], false)
			}
		case slices.Contains(own, name):
		case slices.Contains(programs, name):
			f.remove(lines[i], true)
		default:
			option := append([]string{name}, args...)
			if goodOption(option) != nil {
				f.remove(lines[i], false)
				continue
			}
			if !slices.ContainsFunc(p.Options, func(o []string) bool { return slices.Equal(o, option) }) {
				p.Options = append(p.Options, option)
			}
		}
	}
	for _, r := range remotes {
		s := Server{Host: strings.Trim(r.args[0], "[]"), Port: usualPort, TCP: usualTCP}
		if len(r.args) > 1 {
			var err error
			if s.Port, err = port(r.args[1]); err != nil {
				return err
			}
		}
		if len(r.args) > 2 {
			s.TCP = strings.HasPrefix(r.args[2], "tcp")
		}
		if !slices.Contains(p.Servers, s) {
			p.Servers = append(p.Servers, s)
		}
	}
	if !tun && len(remotes) == 0 {
		return errors.New("this is not an OpenVPN or WireGuard profile")
	}
	return nil
}

var blockStart = regexp.MustCompile(`^<([a-z0-9-]+)>$`)

// split cuts a line into words, the way OpenVPN does.
func split(line string) (out []string, err error) {
	var b strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, r := range line {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			in, escaped = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			in, quote = true, r
		case r == ' ' || r == '\t':
			if in {
				out = append(out, b.String())
				b.Reset()
				in = false
			}
		case (r == '#' || r == ';') && !in:
			return out, nil
		default:
			in = true
			b.WriteRune(r)
		}
	}
	if quote != 0 || escaped {
		return nil, fmt.Errorf("a line of the profile does not end: %q", line)
	}
	if in {
		out = append(out, b.String())
	}
	return out, nil
}

// fetch reads a file next to the profile. A profile from someone else must not
// make Rogue read anything from another folder.
func fetch(name string, beside func(string) ([]byte, error)) (string, error) {
	base := strings.TrimPrefix(name, "./")
	if base == "" || strings.HasPrefix(base, ".") || strings.ContainsAny(base, `/\`) {
		return "", fmt.Errorf("the profile needs %s. Copy it to the folder of the profile, and name it there without a path", name)
	}
	if beside == nil {
		return "", fmt.Errorf("the profile needs %s, which is not here", name)
	}
	b, err := beside(base)
	if err != nil {
		return "", fmt.Errorf("the profile needs %s: %w", name, err)
	}
	return string(b), nil
}

var staticKey = regexp.MustCompile(`-----BEGIN OpenVPN Static key V1-----\s+((?:[0-9a-fA-F]{32}\s+){16})-----END OpenVPN Static key V1-----`)

// armoured takes out the parts of the kind that is wanted, and writes them
// afresh, so that nothing else can hide between them.
func armoured(text, kind string) (string, error) {
	if len(text) > MaxFile {
		return "", errors.New("this file is too large")
	}
	if strings.HasPrefix(kind, "OpenVPN Static") {
		m := staticKey.FindStringSubmatch(text + "\n")
		if m == nil {
			return "", errors.New("there is no OpenVPN key in it")
		}
		return "-----BEGIN " + kind + "-----\n" + strings.Join(strings.Fields(m[1]), "\n") + "\n-----END " + kind + "-----\n", nil
	}
	var out strings.Builder
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != kind && (kind != " KEY" || !strings.HasSuffix(b.Type, "PRIVATE KEY")) {
			continue
		}
		if strings.HasPrefix(b.Type, "ENCRYPTED") || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
			return "", errors.New(needed["askpass"])
		}
		out.Write(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}))
	}
	if out.Len() == 0 {
		return "", errors.New("what it needs is not in it")
	}
	return out.String(), nil
}

func route(args []string) (netip.Prefix, bool) {
	if len(args) == 0 {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(args[0])
	if err != nil || !a.Is4() {
		return netip.Prefix{}, false
	}
	bits := 32
	if len(args) > 1 && args[1] != "default" {
		m, err := netip.ParseAddr(args[1])
		if err != nil || !m.Is4() {
			return netip.Prefix{}, false
		}
		bits = 0
		b := m.As4()
		for _, x := range b {
			for ; x&0x80 != 0; x <<= 1 {
				bits++
			}
		}
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

func nameServer(args []string) (netip.Addr, bool) {
	if len(args) != 2 || args[0] != "DNS" && args[0] != "DNS6" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(args[1])
	return a, err == nil && plain(a)
}

func goodOption(option []string) error {
	bad := errors.New("the profile holds an option that is not on Rogue's list")
	if len(option) == 0 {
		return bad
	}
	r, ok := accepted[option[0]]
	args := option[1:]
	if !ok || len(args) < r.least || len(args) > r.most {
		return bad
	}
	for _, a := range args {
		if !r.form.MatchString(a) {
			return bad
		}
	}
	return nil
}

func (p Profile) checkOpenVPN() error {
	if len(p.Peers) > 0 || len(p.Addresses) > 0 {
		return errors.New("this is not an OpenVPN profile")
	}
	client := false
	for _, o := range p.Options {
		if err := goodOption(o); err != nil {
			return err
		}
		client = client || o[0] == "client"
	}
	if !client {
		return errors.New("this profile cannot be used here: it does not say \"client\", so it is not for a person who connects")
	}
	for name, text := range p.Blocks {
		if files[name] == "" || secretFile(name) {
			return errors.New("the profile holds a file that is not on Rogue's list")
		}
		if good, err := armoured(text, files[name]); err != nil || good != text {
			return errors.New("a certificate in the profile is damaged")
		}
	}
	for _, name := range p.Secret {
		if files[name] == "" || !secretFile(name) {
			return errors.New("the profile holds a key that is not on Rogue's list")
		}
	}
	if p.Blocks["ca"] == "" {
		return errors.New("this profile cannot be used here: it has no certificate (ca) to check the server with, so anyone could pretend to be it")
	}
	return nil
}

// OpenVPNConfig writes a config file. device exists already, and login is the
// file with the user name and password. at gives the address of each server, in
// the order of Servers.
func (p Profile) OpenVPNConfig(s Secrets, at []netip.AddrPort, device, login string) (string, error) {
	if p.Kind != OpenVPN || p.Check() != nil || len(at) != len(p.Servers) {
		return "", errors.New("this is not an OpenVPN profile")
	}
	var b strings.Builder
	line := func(words ...string) {
		for i, w := range words[1:] {
			words[i+1] = `"` + w + `"`
		}
		b.WriteString(strings.Join(words, " ") + "\n")
	}
	for _, o := range p.Options {
		line(slices.Clone(o)...)
	}
	// It makes no device and no route, and runs nothing. Newer versions can move
	// work into the kernel, which needs rights this one does not get.
	for _, o := range []string{"dev-type tun", "ifconfig-noexec", "route-noexec", "script-security 0", "nobind", "persist-tun", "persist-key", "auth-retry none",
		"resolv-retry 0", "connect-retry 2 60", "verb 3", "suppress-timestamps", "ignore-unknown-option disable-dco", "disable-dco"} {
		b.WriteString(o + "\n")
	}
	line("dev", device)
	line("tun-mtu", strconv.Itoa(cmp.Or(p.MTU, 1500)))
	for i, a := range at {
		how := "udp"
		if p.Servers[i].TCP {
			how = "tcp-client"
		}
		if a.Addr().Is6() {
			how = strings.Replace(how+"6", "tcp-client6", "tcp6-client", 1)
		}
		line("remote", a.Addr().String(), strconv.Itoa(int(a.Port())), how)
	}
	if p.Login {
		line("auth-user-pass", login)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		text := p.Blocks[name]
		if slices.Contains(p.Secret, name) {
			good, err := armoured(s[name], files[name])
			if err != nil {
				return "", fmt.Errorf("%s: %w", name, err)
			}
			text = good
		}
		if text != "" {
			fmt.Fprintf(&b, "<%s>\n%s</%s>\n", name, text, name)
		}
	}
	return b.String(), nil
}
