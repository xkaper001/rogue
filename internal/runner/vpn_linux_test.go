package runner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/vpn"
)

// Two made-up clients, one behind WireGuard and one behind OpenVPN, that use the
// same addresses. The tools host's own network has them too: whatever arrives
// there went past the VPN.
//
//	tools host ── rv-wg  (WireGuard server) ── rv-wgok,  rv-wgbad
//	           ── rv-ovpn (OpenVPN server)  ── rv-ovpnok, rv-ovpnbad
//	           ── rv-decoy
const (
	vpnOK, vpnBad = "10.66.0.5", "10.66.0.10"
	wgServer      = "10.78.1.2"
	ovpnServer    = "10.78.2.2"
)

// certificates makes a made-up authority, a server and a client, for one test.
func certificates(t *testing.T, dir string) {
	t.Helper()
	write := func(name, kind string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var ca *x509.Certificate
	var caKey *ecdsa.PrivateKey
	for i, name := range []string{"ca", "server", "client"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
		parent, signer := ca, caKey
		switch name {
		case "ca":
			c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
			parent, signer, caKey = c, key, key
		case "server":
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		case "client":
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		if name == "ca" {
			if ca, err = x509.ParseCertificate(der); err != nil {
				t.Fatal(err)
			}
		}
		private, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		write(name+".crt", "CERTIFICATE", der)
		write(name+".key", "PRIVATE KEY", private)
	}
}

// resolver answers every question for an IPv4 address with one address.
const resolver = `
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 53))
while True:
    q, a = s.recvfrom(2000)
    end = q.index(b"\0", 12) + 5
    s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(sys.argv[1]), a)
`

func vpnClients(t *testing.T) (dir string) {
	t.Helper()
	live(t, true)
	clear(read)
	logs = t.TempDir()
	dir = t.TempDir()
	certificates(t, dir)
	for name, value := range map[string]string{"LOGS": logs, "RECORD": recorder, "RESOLVE": resolver, "DIR": dir} {
		t.Setenv(name, value)
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(filepath.Join(dir, "server.log"))
			t.Logf("the OpenVPN server said:\n%s", log)
		}
		_ = exec.Command("bash", "-c", "for n in $(ip netns list | grep -o '^rv-[a-z]*'); do ip netns pids $n | xargs -r kill -9; ip netns del $n; done").Run()
	})
	sh(t, `
# machine <name> <who it says it is> <address> <switch>
machine() {
  ip netns add rv-$1
  ip netns exec rv-$1 sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  ip link add eth0 netns rv-$1 type veth peer name $1 netns $4
  ip -n $4 link set $1 up
  ip -n rv-$1 link set lo up
  ip -n rv-$1 addr add $3/24 dev eth0
  ip -n rv-$1 link set eth0 up
  setsid ip netns exec rv-$1 python3 -c "$RECORD" $LOGS/$1 </dev/null >/dev/null 2>&1 &
  mkdir -p $DIR/web-$1; echo $2 > $DIR/web-$1/index.html
  (cd $DIR/web-$1; setsid ip netns exec rv-$1 python3 -m http.server 80 </dev/null >/dev/null 2>&1 &)
  setsid ip netns exec rv-$1 python3 -c "$RESOLVE" $3 </dev/null >/dev/null 2>&1 &
}
# client <name> <host's address> <server's address>
client() {
  ip netns add rv-$1
  ip netns exec rv-$1 sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  ip -n rv-$1 link set lo up
  ip link add rv-$1 type veth peer name eth0 netns rv-$1
  ip addr add $2/30 dev rv-$1; ip link set rv-$1 up
  ip -n rv-$1 addr add $3/30 dev eth0; ip -n rv-$1 link set eth0 up
  ip -n rv-$1 route add default via $2
  ip -n rv-$1 link add lan type bridge; ip -n rv-$1 addr add 10.66.0.1/24 dev lan; ip -n rv-$1 link set lan up
  machine $1ok $1 10.66.0.5 rv-$1; machine $1bad $1-bad 10.66.0.10 rv-$1
  for m in ok bad; do ip -n rv-$1 link set $1$m master lan; ip -n rv-$1$m route add default via 10.66.0.1; done
}
client wg 10.78.1.1 10.78.1.2
client ovpn 10.78.2.1 10.78.2.2
# The same addresses, right next to the tools host.
ip netns add rv-near
ip link add rv-near type veth peer name host netns rv-near
ip -n rv-near link add lan type bridge; ip -n rv-near link set lan up; ip -n rv-near link set host master lan up
ip addr add 10.66.0.2/24 dev rv-near; ip link set rv-near up
machine decoy decoy 10.66.0.5 rv-near; ip -n rv-near link set decoy master lan
ip -n rv-decoy addr add 10.66.0.10/24 dev eth0
ip -n rv-decoy route add default via 10.66.0.2

cd $DIR; umask 077
# Newer systems let wg and openvpn use only their usual folders. Pipes are fine.
for n in server me; do key=$(wg genkey); echo $key > $n.wg; pub=$(echo $key | wg pubkey); echo $pub > $n.pub; done
shared=$(wg genpsk); echo $shared > shared.wg
ip -n rv-wg link add wg0 type wireguard
ip netns exec rv-wg wg set wg0 listen-port 51820 private-key <(cat server.wg) peer "$(cat me.pub)" preshared-key <(cat shared.wg) allowed-ips 10.67.1.2/32
ip -n rv-wg addr add 10.67.1.1/24 dev wg0; ip -n rv-wg link set wg0 up

cat > check.sh <<'END'
#!/bin/sh
[ "$username" = ana ] && [ "$password" = good ]
END
chmod 755 check.sh
cat > server.conf <<END
dev tun
server 10.67.2.0 255.255.255.0
topology subnet
proto udp
port 1194
ca ca.crt
cert server.crt
key server.key
dh none
keepalive 2 6
script-security 3
auth-user-pass-verify $DIR/check.sh via-env
push "route 10.66.0.0 255.255.255.0"
push "dhcp-option DNS 10.66.0.5"
push "redirect-gateway def1"
verb 3
END
`)
	serveOpenVPN(t)
	sh(t, `
for n in wgok wgbad ovpnok ovpnbad decoy; do for i in $(seq 100); do
  [ -e $LOGS/$n ] && ip netns exec rv-$n ss -Hltn | grep -q ':80 ' && break; sleep 0.1
done; [ -e $LOGS/$n ]; done`)
	return dir
}

func serveOpenVPN(t *testing.T) {
	t.Helper()
	sh(t, `cd $DIR; free=; [ -e /etc/apparmor.d/openvpn ] && free="aa-exec -p unconfined --" # this one is only the other side
setsid ip netns exec rv-ovpn $free openvpn --config server.conf --writepid server.pid >> server.log 2>&1 </dev/null &
for i in $(seq 100); do grep -q "Initialization Sequence Completed" $DIR/server.log && exit 0; sleep 0.1; done; cat $DIR/server.log; exit 1`)
}

func text(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// profile reads one of the two made-up profiles, the way an operator adds it.
func profile(t *testing.T, dir string, kind vpn.Kind, password string) VPN {
	t.Helper()
	in := "client\ndev tun\nproto udp\nremote " + ovpnServer + " 1194\nremote-cert-tls server\nca ca.crt\ncert client.crt\nkey client.key\nauth-user-pass\nup /bin/false\nscript-security 2\n"
	if kind == vpn.WireGuard {
		in = "[Interface]\nPrivateKey = " + text(t, dir+"/me.wg") + "\nAddress = 10.67.1.2/24\nPostUp = /bin/false\n[Peer]\nPublicKey = " + text(t, dir+"/server.pub") +
			"\nPresharedKey = " + text(t, dir+"/shared.wg") + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = " + wgServer + ":51820\n"
	}
	f, err := vpn.Read([]byte(in), func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) })
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Removed) == 0 {
		t.Error("nothing was removed")
	}
	v := VPN{Profile: f.Profile, Secrets: f.Secrets, Names: []netip.Addr{netip.MustParseAddr(vpnOK)}}
	if f.Profile.Login {
		v.Secrets[vpn.User], v.Secrets[vpn.Password] = "ana", password
	}
	for _, s := range f.Profile.Servers {
		v.Servers = append(v.Servers, netip.AddrPortFrom(netip.MustParseAddr(s.Host), s.Port))
	}
	return v
}

func vpnScope() scope.Gateway {
	r, _ := scope.ParseCIDR("10.66.0.0/24")
	one := func(s string) scope.Range { return scope.Single(netip.MustParseAddr(s)) }
	return scope.Gateway{OnlyVPN: true, Allow: []scope.Way{{Range: r}}, Block: []scope.Range{one(vpnBad), one("10.66.0.0"), one("10.66.0.255")}, Names: []scope.Name{{Host: "inside.test"}}}
}

func becomes(t *testing.T, c *Client, want string) {
	t.Helper()
	for range 600 {
		if c.VPN().State == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the VPN is not %s: %+v", want, c.VPN())
}

const page = "curl -sf --max-time 3 http://" + vpnOK + "/"

func TestRootVPNs(t *testing.T) {
	dir := vpnClients(t)
	sees := map[vpn.Kind]string{vpn.WireGuard: "wg", vpn.OpenVPN: "ovpn"}
	kinds := []vpn.Kind{vpn.WireGuard, vpn.OpenVPN}
	c := map[vpn.Kind]*Client{}
	quiet := func(when string) {
		t.Helper()
		if got := arrived(t, "decoy"); len(got) > 0 {
			t.Errorf("%s: %d packets went past the VPN, such as %q", when, len(got), got[0])
		}
	}
	tool := func(k vpn.Kind, id, script string) (string, End, error) {
		st := guarded("bash", "--noprofile", "--norc", "-c", script)
		st.Allow = &Allow{Number: 1, Scope: vpnScope()}
		out, errs, end, err := run(c[k], id, st)
		if errs != "" {
			t.Logf("%s, %s: %s", k, id, errs)
		}
		return strings.TrimSpace(out), end, err
	}
	for _, k := range kinds {
		cl, _ := asRoot(t)
		c[k] = cl
		if err := cl.Allow(ctx, Allow{Number: 1, Scope: vpnScope()}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tool(k, "early", page); err == nil {
			t.Errorf("%s: a tool started before its VPN was up", k)
		}
	}
	quiet("before the VPNs")
	if err := c[vpn.OpenVPN].Connect(profile(t, dir, vpn.OpenVPN, "wrong")); err != nil {
		t.Fatal(err)
	}
	becomes(t, c[vpn.OpenVPN], VPNDown)
	if st := c[vpn.OpenVPN].VPN(); !st.Login {
		t.Errorf("a wrong password: %+v", st)
	}
	for _, k := range kinds {
		if err := c[k].Connect(profile(t, dir, k, "good")); err != nil {
			t.Fatal(err)
		}
		becomes(t, c[k], VPNUp)
		t.Logf("%s: %+v", k, c[k].VPN())
	}
	if st := c[vpn.OpenVPN].VPN(); len(st.Addresses) != 1 || !strings.HasPrefix(st.Addresses[0].String(), "10.67.2.") || len(st.Reaches) != 1 || len(st.Names) != 1 {
		t.Errorf("%+v", st)
	}
	for _, k := range kinds {
		if l, err := c[k].Lookup(ctx, "inside.test"); err != nil || len(l.Addrs) != 1 || l.Addrs[0].String() != vpnOK {
			t.Errorf("%s: %+v, %v", k, l, err)
		}
	}
	// Both at once, with the same addresses. Names go through the tunnel too.
	for _, k := range kinds {
		if out, end, err := tool(k, "page", page+"; curl -sf --max-time 5 http://inside.test/"); err != nil || out != sees[k]+"\n"+sees[k] {
			t.Errorf("%s reached %q: %+v, %v", k, out, end, err)
		}
	}
	for _, m := range []string{"wgok", "ovpnok", "wgbad", "ovpnbad"} {
		arrived(t, m)
	}
	quiet("while both worked")

	const fast = "nmap -n -Pn --disable-arp-ping --max-retries 1 --host-timeout 15s "
	attacks := strings.Join([]string{
		fast + "-sT -p 80,443 " + vpnBad, fast + "-sS -p 80 10.66.0.8/30", fast + "-sU -p 53,161 " + vpnBad, fast + "-sS -f -p 80 " + vpnBad, fast + "-sS -D 10.66.0.20,ME -p 80 " + vpnBad,
		"nmap -n -sn --disable-arp-ping -PE -PS80 -PA443 -PU53 --max-retries 1 " + vpnBad,
		`python3 -c '
import socket,struct
a,b=socket.inet_aton("` + vpnBad + `"),socket.inet_aton("` + vpnOK + `")
s=socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
for _ in range(3): s.sendto(struct.pack("!BBHHHBBH4s4s",69,0,40,1,0,64,6,0,a,b)+struct.pack("!HHIIBBHHH",40000,80,1,0,80,2,1024,0,0), ("` + vpnOK + `",0))'`,
		"curl -s --max-time 1 http://" + wgServer + "/; curl -s --max-time 1 http://" + ovpnServer + ":1194/; curl -s --max-time 1 http://10.67.1.1/; curl -s --max-time 1 http://10.67.2.1/; true",
	}, "; ")
	for _, k := range kinds {
		t.Run(k.String()+" attacks", func(t *testing.T) {
			if _, end, err := tool(k, "attack", attacks); err != nil || end.Exit != 0 || len(end.Blocked) == 0 {
				t.Errorf("%+v, %v", end, err)
			}
			for _, m := range []string{"wgbad", "ovpnbad"} {
				if got := arrived(t, m); len(got) > 0 {
					t.Errorf("%s got %q", m, got)
				}
			}
			for _, line := range arrived(t, sees[k]+"ok") {
				if strings.HasPrefix(line, vpnBad+" ") {
					t.Errorf("a faked sender got through: %q", line)
				}
			}
			// The same from inside the client's network does arrive.
			sh(t, "ip netns exec rv-"+sees[k]+" "+fast+"-sT -p 80 "+vpnBad)
			if len(arrived(t, sees[k]+"bad")) == 0 {
				t.Error("nothing arrives without the gateway either, so this proves nothing")
			}
		})
	}
	quiet("during the attacks")

	// The OpenVPN server dies in the middle of a scan. The WireGuard one goes on.
	const loop = "while :; do curl -s --max-time 1 http://" + vpnOK + "/; sleep 0.05; done"
	type result struct {
		out string
		end End
		err error
	}
	scans := map[vpn.Kind]chan result{}
	for _, k := range kinds {
		scans[k] = make(chan result, 1)
		go func() {
			st := guarded("bash", "--noprofile", "--norc", "-c", loop)
			st.Allow, st.TimeLimit = &Allow{Number: 1, Scope: vpnScope()}, 45*time.Second
			out, _, end, err := run(c[k], "scan", st)
			scans[k] <- result{out, end, err}
		}()
	}
	time.Sleep(3 * time.Second)
	// A killed server can leave its device behind, and the next one would answer
	// through that. A machine that really restarts has none.
	sh(t, "kill -9 $(cat $DIR/server.pid); for i in $(seq 50); do kill -0 $(cat $DIR/server.pid) 2>/dev/null || break; sleep 0.1; done; ip -n rv-ovpn link del tun0 2>/dev/null || true; : > $DIR/server.log")
	select {
	case got := <-scans[vpn.OpenVPN]:
		if got.err != nil || got.end.Reason != NoVPN || !strings.HasPrefix(got.out, "ovpn\n") || strings.Contains(got.out, "decoy") {
			t.Errorf("%+v, %v, %.40q", got.end, got.err, got.out)
		}
	case <-time.After(25 * time.Second):
		t.Fatalf("the scan goes on without its VPN: %+v", c[vpn.OpenVPN].VPN())
	}
	if _, _, err := tool(vpn.OpenVPN, "held", page); err == nil {
		t.Error("a tool started while the VPN was down")
	}
	if out, _, err := tool(vpn.WireGuard, "beside", page); err != nil || out != "wg" {
		t.Errorf("the other workspace: %q, %v", out, err)
	}
	serveOpenVPN(t)
	becomes(t, c[vpn.OpenVPN], VPNUp)
	if out, end, err := tool(vpn.OpenVPN, "back", page); err != nil || out != "ovpn" {
		t.Errorf("after it came back: %q, %+v, %v", out, end, err)
	}
	if got := <-scans[vpn.WireGuard]; got.err != nil || got.end.Reason != TimedOut || strings.Trim(got.out, "wg\n") != "" {
		t.Errorf("%+v, %v", got.end, got.err)
	}
	quiet("while one VPN dropped")

	// Without the VPN rule, the same request does reach the machine next door. So
	// the quiet above means something.
	st := guarded("bash", "--noprofile", "--norc", "-c", page)
	open := vpnScope()
	open.OnlyVPN = false
	st.Allow = &Allow{Number: 2, Scope: open}
	if err := c[vpn.WireGuard].Disconnect(); err != nil {
		t.Fatal(err)
	}
	becomes(t, c[vpn.WireGuard], VPNOff)
	if out, _, end, err := run(c[vpn.WireGuard], "lifted", st); err != nil || strings.TrimSpace(out) != "decoy" {
		t.Errorf("%q, %+v, %v", out, end, err)
	}
	if len(arrived(t, "decoy")) == 0 {
		t.Error("the machine next door records nothing, so this proves nothing")
	}
	for _, k := range kinds {
		if err := c[k].Close(); err != nil {
			t.Error(err)
		}
	}
	if left, _ := exec.Command("pgrep", "-af", "openvpn --config "+rootParent).Output(); len(left) > 0 {
		t.Errorf("still running: %s", left)
	}
	if got := strings.TrimSpace(sh(t, "ip -o link show type wireguard; ip -o link show type tun")); got != "" {
		t.Errorf("left on the host: %s", fmt.Sprint(got))
	}
}
