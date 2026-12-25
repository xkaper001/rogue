package vpn

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Made-up keys and certificates: the right shape, and nothing behind it.
func block(kind, inside string) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte(inside)}))
}

func madeUp(n byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune('a'+n)), 32)))
}

var (
	ca, cert  = block("CERTIFICATE", "made-up ca"), block("CERTIFICATE", "made-up cert")
	key       = block("PRIVATE "+"KEY", "made-up key")
	static    = "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) + "-----END OpenVPN Static key V1-----\n"
	labConfig = `client
dev tun
proto udp
remote vpn.lab.test 1337
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
comp-lzo
verb 3
data-ciphers-fallback AES-128-CBC
data-ciphers AES-256-CBC:AES-256-GCM
tls-cipher "DEFAULT:@SECLEVEL=0"
auth SHA256
key-direction 1 ; a comment
up /etc/openvpn/update
script-security 2
<ca>
` + ca + `</ca>
<cert>
Certificate: something a program printed
` + cert + `</cert>
<key>
` + key + `</key>
<tls-auth>
#
# 2048 bit OpenVPN static key
#
` + static + `</tls-auth>
`
)

func TestReadOpenVPN(t *testing.T) {
	f, err := Read([]byte(labConfig), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Removed{{"up /etc/openvpn/update", true}, {"script-security 2", true}}; !slices.Equal(f.Removed, want) {
		t.Errorf("removed %+v", f.Removed)
	}
	p := f.Profile
	if want := []Server{{"vpn.lab.test", 1337, false}}; !slices.Equal(p.Servers, want) || p.Login {
		t.Errorf("%+v", p)
	}
	if f.Secrets["key"] != key || f.Secrets["tls-auth"] != static || p.Missing(f.Secrets) != "" || p.Missing(nil) != "key" {
		t.Errorf("secrets: %v", p.Secret)
	}
	saved, _ := json.Marshal(p)
	if strings.Contains(string(saved), "made-up key") || strings.Contains(string(saved), "PRIVATE") || strings.Contains(string(saved), "0123456789abcdef") {
		t.Errorf("a key is in what gets saved: %s", saved)
	}
	text, err := p.OpenVPNConfig(f.Secrets, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1337")}, "vpn", "/x/login")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"script-security 0\n", "route-noexec\n", "ifconfig-noexec\n", `remote "192.0.2.1" "1337" "udp"`, `dev "vpn"`, "<key>\n" + key + "</key>\n", `tls-cipher "DEFAULT:@SECLEVEL=0"`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	for _, not := range []string{"update", "script-security \"2", "vpn.lab.test", "auth-user-pass", "something a program printed"} {
		if strings.Contains(text, not) {
			t.Errorf("%q is in\n%s", not, text)
		}
	}
}

// Whatever way a profile writes it, nothing in it may run a program, read a file
// or change the computer.
func TestNothingHarmfulGetsThrough(t *testing.T) {
	base := "client\ndev tun\nremote 192.0.2.1\n<ca>\n" + ca + "</ca>\n"
	for _, line := range []string{
		"up /bin/evil", "\tup   '/bin/evil x'", "--up /bin/evil", `"up" /bin/evil`, `u\p /bin/evil`, "up\t/bin/evil", "down /bin/evil", "route-up /bin/evil", "ipchange /bin/evil",
		"plugin /lib/evil.so", "tls-verify /bin/evil", "script-security 3", "iproute /bin/evil", "engine evil", "providers evil", "auth-user-pass-verify /bin/evil via-env",
		"setenv opt up /bin/evil", "setenv LD_PRELOAD evil", "config /etc/evil", "cd /etc/evil", "chroot /evil", "log /etc/evil", "log-append /etc/evil", "status /etc/evil", "writepid /etc/evil",
		"management /evil unix", "daemon evil", "inetd evil", "syslog evil", "tmp-dir /evil", "capath /evil", "dh /evil", "replay-persist /evil", "mktun evil", "ifconfig-push evil",
		"<up>\n/bin/evil\n</up>", "<plugin>\n/bin/evil\n</plugin>", "cipher AES\"\nup evil", `cipher "x\"y evil"`, `verify-x509-name "a\\" evil`, "cipher evil/../x", "UP /bin/evil",
		"<connection>\nremote 192.0.2.2\nup /bin/evil\n</connection>",
	} {
		f, err := Read([]byte(base+line+"\n"), nil)
		if err != nil {
			continue // refused as a whole
		}
		text, err := f.Profile.OpenVPNConfig(f.Secrets, slices.Repeat([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1194")}, len(f.Profile.Servers)), "vpn", "/x/login")
		if err != nil {
			t.Errorf("%q: %v", line, err)
		}
		if strings.Contains(strings.ToLower(text), "evil") {
			t.Errorf("%q gets through:\n%s", line, text)
		}
	}
	for _, line := range []string{"up /bin/x", "plugin x", "route-up x", "script-security 2", "<up>\nx\n</up>"} {
		if f, err := Read([]byte(base+line), nil); err != nil || len(f.Removed) != 1 || !f.Removed[0].Runs {
			t.Errorf("%q: nobody is told that this could run a program: %+v, %v", line, f, err)
		}
	}
}

func TestProfilesRogueCannotUse(t *testing.T) {
	block := "<ca>\n" + ca + "</ca>\n"
	for name, text := range map[string]string{
		"empty": "", "other text": "hello there\n", "tap": "client\ndev tap\nremote a.test\n" + block, "tap by type": "client\ndev tun\ndev-type tap\nremote a.test\n" + block,
		"no server": "client\ndev tun\n" + block, "no ca": "client\ndev tun\nremote a.test\n", "static key": "dev tun\nremote a.test\nsecret x\n",
		"a server's": "dev tun\nserver 10.0.0.0 255.0.0.0\n", "proxy": "client\ndev tun\nremote a.test\nhttp-proxy x 1\n" + block, "smart card": "client\ndev tun\nremote a.test\npkcs11-id x\n" + block,
		"no client": "dev tun\nremote a.test\n" + block, "cut off": "client\ndev tun\nremote a.test\n<ca>\n", "open quote": "client\ndev \"tun\n", "bad port": "client\ndev tun\nremote a.test 0\n" + block,
		"hidden characters": "client\x00\ndev tun\n", "a locked key": "client\ndev tun\nremote a.test\n" + block + "<key>\n" + blockOf("ENCRYPTED PRIVATE "+"KEY") + "</key>\n",
		"a bad host": "client\ndev tun\nremote -oEvil\n" + block,
	} {
		if f, err := Read([]byte(text), nil); err == nil {
			t.Errorf("%s: accepted as %+v", name, f.Profile)
		}
	}
}

func blockOf(kind string) string { return block(kind, "x") }

func TestFilesBesideTheProfile(t *testing.T) {
	folder := map[string]string{"ca.crt": ca, "me.key": key, "ta.key": static, "login": "ana\nsecret-word\n", "notes": "nothing"}
	var asked []string
	beside := func(name string) ([]byte, error) {
		asked = append(asked, name)
		if text, ok := folder[name]; ok {
			return []byte(text), nil
		}
		return nil, errors.New("it is not there")
	}
	base := "client\ndev tun\nremote a.test 443 tcp\n"
	f, err := Read([]byte(base+"ca ca.crt\nkey ./me.key\ntls-auth ta.key 1\nauth-user-pass login\n"), beside)
	if err != nil {
		t.Fatal(err)
	}
	if f.Profile.Blocks["ca"] != ca || f.Secrets["key"] != key || f.Secrets["tls-auth"] != static || f.Secrets[User] != "ana" || f.Secrets[Password] != "secret-word" || !f.Profile.Servers[0].TCP {
		t.Errorf("%+v", f)
	}
	if !slices.ContainsFunc(f.Profile.Options, func(o []string) bool { return slices.Equal(o, []string{"key-direction", "1"}) }) {
		t.Errorf("%v", f.Profile.Options)
	}
	asked = nil
	for _, line := range []string{"ca /home/me/.ssh/id_rsa", "ca ../ca.crt", "ca .hidden", "ca x/ca.crt", `ca x\\ca.crt`, "ca missing", "ca notes", "ca me.key", "ca"} {
		if _, err := Read([]byte(base+line+"\n"), beside); err == nil {
			t.Errorf("%q was accepted", line)
		}
	}
	for _, a := range asked {
		if strings.ContainsAny(a, `/\`) || strings.HasPrefix(a, ".") {
			t.Errorf("read %q", a)
		}
	}
	// A saved login that is missing is asked for.
	if f, err := Read([]byte(base+"ca ca.crt\nauth-user-pass /etc/login\n"), beside); err != nil || !f.Profile.Login || f.Profile.Missing(f.Secrets) != User {
		t.Errorf("%+v, %v", f, err)
	}
}

func TestSeveralServers(t *testing.T) {
	f, err := Read([]byte("client\ndev tun\nport 1000\nremote a.test\nremote b.test 2000\nremote 2001:db8::1 3000 tcp6-client\n<connection>\nremote c.test\nproto tcp\nport 443\n</connection>\n<ca>\n"+ca+"</ca>\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []Server{{"a.test", 1000, false}, {"b.test", 2000, false}, {"2001:db8::1", 3000, true}, {"c.test", 443, true}}
	if !slices.Equal(f.Profile.Servers, want) {
		t.Errorf("%v", f.Profile.Servers)
	}
	at := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1000"), netip.MustParseAddrPort("192.0.2.2:2000"), netip.MustParseAddrPort("[2001:db8::1]:3000"), netip.MustParseAddrPort("192.0.2.3:443")}
	text, err := f.Profile.OpenVPNConfig(nil, at, "vpn", "")
	if err != nil || !strings.Contains(text, `remote "2001:db8::1" "3000" "tcp6-client"`) || !strings.Contains(text, `remote "192.0.2.3" "443" "tcp-client"`) {
		t.Errorf("%v\n%s", err, text)
	}
}

func wg(extra string) string {
	return "[Interface]\nPrivateKey = " + madeUp(1) + "\nAddress = 10.9.0.2/24, fd00:9::2/64\nDNS = 10.9.0.1, corp.test\nMTU = 1500\nPostUp = iptables -A x\n" + extra +
		"\n[Peer] # the office\nPublicKey = " + madeUp(2) + "\nPresharedKey = " + madeUp(3) + "\nAllowedIPs = 10.0.0.0/8,fd00:a::/64\nEndpoint = [2001:db8::5]:51820\nPersistentKeepalive = 0\n"
}

func TestReadWireGuard(t *testing.T) {
	f, err := Read([]byte(wg("Table = off")), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := f.Profile
	if p.Kind != WireGuard || p.MTU != 1420 || len(p.Addresses) != 2 || !slices.Equal(p.Names, []netip.Addr{netip.MustParseAddr("10.9.0.1")}) || !slices.Equal(p.Servers, []Server{{"2001:db8::5", 51820, false}}) {
		t.Errorf("%+v", p)
	}
	if want := []Removed{{"DNS = corp.test", false}, {"PostUp = iptables -A x", true}}; !slices.Equal(f.Removed, want) {
		t.Errorf("%+v", f.Removed)
	}
	saved, _ := json.Marshal(p)
	if strings.Contains(string(saved), madeUp(1)) || strings.Contains(string(saved), madeUp(3)) {
		t.Errorf("a key is in what gets saved: %s", saved)
	}
	text, err := p.WireGuardConfig(f.Secrets, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::5]:51820")})
	want := "[Interface]\nPrivateKey = " + madeUp(1) + "\n[Peer]\nPublicKey = " + madeUp(2) + "\nEndpoint = [2001:db8::5]:51820\nPersistentKeepalive = 25\nPresharedKey = " + madeUp(3) + "\nAllowedIPs = 10.0.0.0/8\nAllowedIPs = fd00:a::/64\n"
	if err != nil || text != want {
		t.Errorf("%v\n%s", err, text)
	}
	for name, text := range map[string]string{
		"no key": strings.Replace(wg(""), "PrivateKey", "Private", 1), "a damaged key": strings.Replace(wg(""), madeUp(2), "abc", 1), "no server": strings.Replace(wg(""), "Endpoint", "End", 1),
		"no address": strings.Replace(wg(""), "Address", "Adress", 1), "no peer": "[Interface]\nPrivateKey = " + madeUp(1) + "\nAddress = 10.9.0.2\n", "not a line": wg("what is this"),
	} {
		if f, err := Read([]byte(text), nil); err == nil {
			t.Errorf("%s: accepted as %+v", name, f.Profile)
		}
	}
}

func TestPushed(t *testing.T) {
	got := ReadPushed("PUSH_REPLY,route 10.10.10.0 255.255.254.0,route-ipv6 dead:beef::/64,dhcp-option DNS 10.10.10.3,dhcp-option DOMAIN x,script /bin/evil,ifconfig-ipv6 dead:beef:2::1023/64 dead:beef:2::1,ifconfig 10.10.14.37 255.255.254.0,peer-id 1")
	want := Pushed{Addresses: []netip.Addr{netip.MustParseAddr("dead:beef:2::1023"), netip.MustParseAddr("10.10.14.37")},
		Routes: []netip.Prefix{netip.MustParsePrefix("10.10.10.0/23"), netip.MustParsePrefix("dead:beef::/64")}, Names: []netip.Addr{netip.MustParseAddr("10.10.10.3")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

// Every option in what is written must be one that Rogue chose, whatever the file
// says, and what is saved must read as the same profile.
func FuzzRead(f *testing.F) {
	f.Add(labConfig)
	f.Add(wg(""))
	f.Add("client\ndev tun\nremote a.test\nauth-user-pass\n<ca>\n" + ca + "</ca>\nverify-x509-name 'C=x, CN=y' subject\n")
	f.Fuzz(func(t *testing.T, text string) {
		got, err := Read([]byte(text), func(string) ([]byte, error) { return []byte(ca), nil })
		if err != nil {
			return
		}
		p := got.Profile
		saved, err := json.Marshal(p)
		var back Profile
		if err = errors.Join(err, json.Unmarshal(saved, &back)); err != nil || back.Check() != nil {
			t.Fatalf("what is saved cannot be used: %v, %v\n%s", err, back.Check(), saved)
		}
		at := slices.Repeat([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1194")}, len(p.Servers))
		if p.Kind == WireGuard {
			if _, err := p.WireGuardConfig(got.Secrets, at); err != nil {
				t.Fatal(err)
			}
			return
		}
		config, err := p.OpenVPNConfig(got.Secrets, at, "vpn", "/x/login")
		if err != nil {
			t.Fatal(err)
		}
		in := ""
		for line := range strings.Lines(config) {
			line = strings.TrimSpace(line)
			if in != "" {
				if line == "</"+in+">" {
					in = ""
				} else if strings.ContainsAny(line, "<>") {
					t.Fatalf("%q inside <%s>", line, in)
				}
				continue
			}
			words, err := split(line)
			if err != nil || len(words) == 0 {
				t.Fatalf("%q: %v", line, err)
			}
			if m := blockStart.FindStringSubmatch(words[0]); m != nil && files[m[1]] != "" {
				in = m[1]
				continue
			}
			mine := []string{"dev-type", "ifconfig-noexec", "route-noexec", "script-security", "nobind", "persist-tun", "persist-key", "auth-retry", "resolv-retry", "connect-retry", "verb", "suppress-timestamps", "ignore-unknown-option", "disable-dco", "dev", "tun-mtu", "remote", "auth-user-pass"}
			if _, ok := accepted[words[0]]; !ok && !slices.Contains(mine, words[0]) || words[0] == "script-security" && line != "script-security 0" {
				t.Fatalf("%q", line)
			}
		}
	})
}
