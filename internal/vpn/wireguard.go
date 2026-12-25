package vpn

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// keepalive is how often this side says something, in seconds. Without it nobody
// could tell a quiet tunnel from a broken one.
const keepalive = 25

func wgKey(s string) error {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return errors.New("a key in the profile is damaged")
	}
	return nil
}

func (f *Found) readWireGuard(text string) error {
	p := &f.Profile
	p.Kind = WireGuard
	var peer *Peer
	section := ""
	for raw := range strings.Lines(text) {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			switch section {
			case "[interface]":
			case "[peer]":
				p.Peers = append(p.Peers, Peer{Server: -1})
				peer = &p.Peers[len(p.Peers)-1]
			default:
				f.remove(line, false)
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		if !ok {
			return fmt.Errorf("%q is not a line of a WireGuard profile", line)
		}
		var err error
		switch section + name {
		case "[interface]privatekey":
			if err = wgKey(value); err == nil && f.Secrets[PrivateKey] != "" {
				err = errors.New("the profile holds two private keys")
			}
			if err == nil {
				f.secret(PrivateKey, value)
			}
		case "[interface]address":
			var list []netip.Prefix
			list, err = prefixes(value)
			p.Addresses = append(p.Addresses, list...)
		case "[interface]dns":
			for _, v := range commas(value) {
				if a, err := netip.ParseAddr(v); err == nil {
					p.Names = append(p.Names, a)
				} else {
					f.remove("DNS = "+v, false) // a domain to add to names
				}
			}
		case "[interface]mtu":
			p.MTU, err = strconv.Atoi(value)
			p.MTU = min(p.MTU, 1420) // larger ones do not fit in the host's own packets
		case "[interface]listenport", "[interface]fwmark", "[interface]table", "[interface]saveconfig", "[peer]persistentkeepalive":
			// Rogue sets these itself.
		case "[interface]preup", "[interface]postup", "[interface]predown", "[interface]postdown":
			f.remove(line, true)
		case "[peer]publickey":
			err = wgKey(value)
			peer.PublicKey = value
		case "[peer]presharedkey":
			if err = wgKey(value); err == nil {
				peer.Shared = true
				f.secret(SharedKey+strconv.Itoa(len(p.Peers)-1), value)
			}
		case "[peer]allowedips":
			var list []netip.Prefix
			list, err = prefixes(value)
			peer.Allowed = append(peer.Allowed, list...)
			p.Routes = append(p.Routes, list...)
		case "[peer]endpoint":
			var s Server
			if s, err = endpoint(value); err == nil {
				p.Servers = append(p.Servers, s)
				peer.Server = len(p.Servers) - 1
			}
		default:
			f.remove(line, false)
		}
		if err != nil {
			return err
		}
	}
	if f.Secrets[PrivateKey] == "" {
		return errors.New("the profile holds no private key")
	}
	return nil
}

func endpoint(s string) (Server, error) {
	at := strings.LastIndex(s, ":")
	if at < 0 {
		return Server{}, fmt.Errorf("%q is not a server with a port", s)
	}
	n, err := port(s[at+1:])
	return Server{Host: strings.Trim(s[:at], "[]"), Port: n}, err
}

func commas(s string) (out []string) {
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func prefixes(s string) (out []netip.Prefix, err error) {
	for _, v := range commas(s) {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("%q is not an address or a range", v)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func (p Profile) checkWireGuard() error {
	if len(p.Options) > 0 || len(p.Blocks) > 0 || p.Login || len(p.Peers) == 0 {
		return errors.New("this is not a WireGuard profile")
	}
	if len(p.Addresses) == 0 {
		return errors.New("the profile gives this side no address")
	}
	for _, a := range p.Addresses {
		if !plain(a.Addr()) {
			return errors.New("the address of this side makes no sense")
		}
	}
	for _, x := range p.Peers {
		if err := wgKey(x.PublicKey); err != nil {
			return err
		}
		if x.Server < 0 || x.Server >= len(p.Servers) || p.Servers[x.Server].TCP {
			return errors.New("the profile does not say where the other side is")
		}
		if len(x.Allowed) > maxEntries {
			return errors.New("the profile holds too much")
		}
		for _, r := range x.Allowed {
			if !r.IsValid() {
				return errors.New("the profile holds a range that makes no sense")
			}
		}
	}
	return nil
}

// WireGuardConfig writes the input for "wg setconf". at gives the address of each
// server, in the order of Servers.
func (p Profile) WireGuardConfig(s Secrets, at []netip.AddrPort) (string, error) {
	if p.Kind != WireGuard || p.Check() != nil || len(at) != len(p.Servers) {
		return "", errors.New("this is not a WireGuard profile")
	}
	if err := wgKey(s[PrivateKey]); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", s[PrivateKey])
	for i, x := range p.Peers {
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nEndpoint = %s\nPersistentKeepalive = %d\n", x.PublicKey, at[x.Server], keepalive)
		if x.Shared {
			key := s[SharedKey+strconv.Itoa(i)]
			if err := wgKey(key); err != nil {
				return "", err
			}
			fmt.Fprintf(&b, "PresharedKey = %s\n", key)
		}
		for _, r := range x.Allowed {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", r.Masked())
		}
	}
	return b.String(), nil
}
