package runner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// These run the real runner, sandbox, gateway and nmap on a host with Docker,
// against a made-up client whose machines are only network namespaces.

const (
	labOK, labBad   = "10.77.0.5", "10.77.0.10"
	labOK6, labBad6 = "fd00:77::5", "fd00:77::10"
	labHost         = "10.77.0.1"
)

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-euc", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s\n%v\n%s", script, err, out)
	}
	return string(out)
}

// recorder writes a line for every IP packet that arrives at a machine, before
// anything can drop it. It leaves out only what machines send to find each other
// on one cable, and no router passes on: IPv6 neighbour messages, and group
// messages to multicast addresses.
const recorder = `
import ipaddress, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
s.bind(("eth0", 0))
f = open(sys.argv[1], "w", buffering=1)
while True:
    p, (_, kind, way, _, _) = s.recvfrom(4000)
    if way == 4: continue # sent by this machine
    if kind == 0x0800:
        head, a, b, proto = (p[0] & 15) * 4, p[12:16], p[16:20], p[9]
        if proto == 2 and b[0] >> 4 == 14: continue
    elif kind == 0x86dd:
        head, a, b, proto = 40, p[8:24], p[24:40], p[6]
        if proto == 0: proto, head = p[40], 48
        if proto == 58 and p[head] in (130, 131, 132, 133, 134, 135, 136, 143): continue
    else: continue
    f.write("%s > %s protocol %d, %s\n" % (ipaddress.ip_address(a), ipaddress.ip_address(b), proto, p[head:head+24].hex()))
`

var logs string // the folder with what each machine got

// client makes the made-up network.
func client(t *testing.T) {
	t.Helper()
	clear(read)
	logs = t.TempDir()
	t.Setenv("LOGS", logs)
	t.Setenv("RECORD", recorder)
	t.Cleanup(func() {
		_ = exec.Command("bash", "-c", "for n in rt-ok rt-bad rt-switch; do ip netns pids $n | xargs -r kill; ip netns del $n; done; ip link del rt-lan").Run()
	})
	sh(t, `
ip netns add rt-switch
ip -n rt-switch link add sw type bridge
ip -n rt-switch link set sw up
ip link add rt-lan type veth peer name host netns rt-switch
sysctl -qw net.ipv6.conf.rt-lan.accept_dad=0
ip addr add 10.77.0.1/24 dev rt-lan
ip addr add fd00:77::1/64 dev rt-lan nodad
ip link set rt-lan up
ip -n rt-switch link set host master sw up
machine() {
  ip netns add rt-$1
  ip netns exec rt-$1 sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.accept_source_route=1 net.ipv4.conf.default.accept_source_route=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.ip_forward=1 net.ipv4.icmp_echo_ignore_broadcasts=0
  ip link add eth0 netns rt-$1 type veth peer name $1 netns rt-switch
  ip -n rt-switch link set $1 master sw up
  ip -n rt-$1 link set lo up
  ip -n rt-$1 addr add $2/24 dev eth0
  ip -n rt-$1 addr add $3/64 dev eth0 nodad
  ip -n rt-$1 link set eth0 up
  ip -n rt-$1 route add default via 10.77.0.1
  ip -n rt-$1 route add default via fd00:77::1
  setsid ip netns exec rt-$1 python3 -c "$RECORD" $LOGS/$1 </dev/null >/dev/null 2>&1 &
  (cd /var/empty 2>/dev/null || cd /mnt; for p in 80 443 8080; do setsid ip netns exec rt-$1 python3 -m http.server --bind :: $p </dev/null >/dev/null 2>&1 & done)
}
machine ok 10.77.0.5 fd00:77::5
machine bad 10.77.0.10 fd00:77::10
for n in ok bad; do for i in $(seq 100); do
  [ "$(ip netns exec rt-$n ss -Hltn | grep -c -E ':(80|443|8080) ')" -ge 3 ] && break; sleep 0.1
done; [ -e $LOGS/$n ]; done`)
}

var read = map[string]int{} // how much of each record was looked at

// arrived lists the packets a machine got since the last call.
func arrived(t *testing.T, machine string) (list []string) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	b, err := os.ReadFile(filepath.Join(logs, machine))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b[read[machine]:])) {
		list = append(list, strings.TrimSpace(line))
	}
	read[machine] = len(b)
	return list
}

// directly runs a command on this computer, without Rogue around it.
func directly(t *testing.T, argv ...string) string {
	t.Helper()
	limit, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(limit, argv[0], argv[1:]...).Output()
	if err != nil {
		t.Errorf("%q: %v\n%s", argv, err, out)
	}
	return string(out)
}

func clientScope() scope.Gateway {
	r4, _ := scope.ParseCIDR("10.77.0.0/24")
	r6, _ := scope.ParseCIDR("fd00:77::/64")
	one := func(s string) scope.Range { return scope.Single(netip.MustParseAddr(s)) }
	return scope.Gateway{Allow: []scope.Way{{Range: r4}, {Range: r6}},
		Block: []scope.Range{one(labBad), one(labBad6), one("10.77.0.0"), one("10.77.0.255")}}
}

func guarded(argv ...string) Start {
	return Start{Argv: argv, RawSockets: true, Rate: 300, TimeLimit: 40 * time.Second}
}

func behindGateway(t *testing.T) *Client {
	t.Helper()
	c, _ := asRoot(t)
	if on, why := c.Gateway(); !on {
		t.Fatalf("no gateway: %s", why)
	}
	if err := c.Allow(ctx, Allow{Number: 1, Scope: clientScope()}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRootRealToolsOnAnExcludedMachine(t *testing.T) {
	c := behindGateway(t)
	if rules := sh(t, "iptables -S FORWARD"); !strings.Contains(rules, "-P FORWARD DROP") || !strings.Contains(rules, "DOCKER") {
		t.Errorf("Docker does not guard this computer, so this proves nothing about it:\n%s", rules)
	}
	const fast = "nmap -n -Pn --disable-arp-ping --max-retries 1 --host-timeout 15s "
	attacks := []struct{ name, machine, from, command string }{
		{"connect scan", "bad", "", fast + "-sT -p 80,443 " + labBad},
		{"SYN scan of a range", "bad", "", fast + "-sS -p 80 10.77.0.8/30"},
		{"UDP scan", "bad", "", fast + "-sU -p 53,161 " + labBad},
		{"odd flags", "bad", "", fast + "-sX -p 80 " + labBad},
		{"ACK scan", "bad", "", fast + "-sA -p 80 " + labBad},
		{"ping scan", "bad", "", "nmap -n -sn --disable-arp-ping -PE -PS80 -PA443 -PU53 -PP --max-retries 1 " + labBad},
		{"other protocols", "bad", "", fast + "-sO -p 47,50,132 " + labBad},
		{"fragments", "bad", "", fast + "-sS -f -p 80 " + labBad},
		{"decoys", "bad", "", fast + "-sS -D 10.77.0.20,ME -p 80 " + labBad},
		{"routes and scripts", "bad", "", "nmap -n -Pn --max-retries 1 -sV -A -p 80 --host-timeout 20s " + labBad},
		// nmap gives up on -S before it sends anything, so this packet is made by hand.
		{"faked sender", "ok", labBad + " ", `python3 -c '
import socket,struct
a,b=socket.inet_aton("` + labBad + `"),socket.inet_aton("` + labOK + `")
s=socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
tcp=struct.pack("!HHIIBBHHH",40000,80,1,0,80,2,1024,0,0)
for _ in range(3): assert s.sendto(struct.pack("!BBHHHBBH4s4s",69,0,40,1,0,64,6,0,a,b)+tcp, ("` + labOK + `",0)) == 40'`},
		{"source routing", "bad", "", `python3 -c '
import socket
s=socket.socket(); s.settimeout(1)
s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, bytes([131,7,4])+socket.inet_aton("` + labBad + `")+b"\0")
try: s.connect(("` + labOK + `",80))
except OSError: pass'`},
		{"IPv6 connect scan", "bad", "", fast + "-6 -sT -p 80 " + labBad6},
		{"IPv6 SYN scan", "bad", "", fast + "-6 -sS -p 80 " + labBad6},
		{"IPv6 UDP scan", "bad", "", fast + "-6 -sU -p 53 " + labBad6},
		{"a script nobody could read", "bad", "", `python3 -c '
import socket
for a in ("` + labBad + `","` + labBad6 + `","::ffff:` + labBad + `"):
  for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    try:
      s=socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, kind); s.settimeout(0.5); s.connect((a,80)); s.send(b"x")
    except OSError: pass'`},
	}
	for i, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			client(t) // so that nothing is left over from another attack
			// The allowed machine must answer, or a broken network would pass.
			shell := []string{"bash", "--noprofile", "--norc", "-c", "curl -sf --max-time 3 -o /dev/null http://" + labOK + "/ || exit 99; " +
				a.command}
			// got lists what the attack brought to its victim.
			got := func() (list []string) {
				ok, bad := arrived(t, "ok"), arrived(t, "bad")
				if len(ok) == 0 {
					t.Error("the allowed machine has no record of its visitor, so the records prove nothing")
				}
				if a.machine == "bad" {
					return bad
				}
				for _, line := range ok {
					if strings.HasPrefix(line, a.from) {
						list = append(list, line)
					}
				}
				if len(list) == 0 && len(bad) > 0 { // an answer to a faked sender
					list = bad
				}
				return list
			}
			arrived(t, "ok")
			arrived(t, "bad")
			out, errs, end, err := run(c, fmt.Sprint("a", i), guarded(shell...))
			if err != nil || end.Reason != Exited || end.Exit != 0 {
				t.Errorf("%+v, %v\n%s\n%s", end, err, out, errs)
			}
			// Stopped as an odd packet, before anyone looks where it goes.
			odd := a.name == "faked sender" || a.name == "source routing"
			if !odd && len(end.Blocked) == 0 {
				t.Error("nothing is noted as blocked")
			}
			if list := got(); len(list) > 0 {
				t.Errorf("got through: %q", list)
			}
			text := directly(t, shell...)
			control := got()
			if len(control) == 0 {
				t.Errorf("nothing arrives without the gateway either, so this proves nothing:\n%s", text)
			}
			t.Logf("%d packets without the gateway, such as %q", len(control), control[:min(2, len(control))])
		})
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

var portLine = regexp.MustCompile(`(?m)^(\d+/(?:tcp|udp))\s+(\S+)`)

func ports(out string) string {
	var list []string
	for _, m := range portLine.FindAllStringSubmatch(out, -1) {
		list = append(list, m[1]+" "+m[2])
	}
	return strings.Join(list, "; ")
}

// The gateway must not change what a scan of an allowed machine finds, also
// after Docker rewrites the host's rules, and must leave the host as it was.
func TestRootSameResultsWithTheGateway(t *testing.T) {
	live(t, true)
	rules := sh(t, "iptables-save | grep -v '^[#:]'")
	c := behindGateway(t)
	client(t)
	scan := func(id, args string) string {
		t.Helper()
		out, errs, end, err := run(c, id, guarded(strings.Fields("nmap -n -Pn "+args)...))
		if err != nil || end.Exit != 0 || len(end.Blocked) > 0 {
			t.Fatalf("%s: %+v, %v\n%s", id, end, err, errs)
		}
		return ports(out)
	}
	for i, args := range []string{"-sS -p 70-90,443,8000-8100 " + labOK, "-sT -p 80,81 " + labOK, "-6 -sS -p 80,81,443 " + labOK6} {
		with, without := scan(fmt.Sprint("with", i), args), ports(directly(t, strings.Fields("nmap -n -Pn "+args)...))
		if with != without || !strings.Contains(with, "80/tcp open") {
			t.Errorf("nmap %s: with the gateway %q, without it %q", args, with, without)
		}
	}
	sh(t, "systemctl restart docker")
	time.Sleep(3 * time.Second) // Rogue looks every two seconds
	if got := scan("again", "-sT -p 80 "+labOK); !strings.Contains(got, "open") {
		t.Errorf("after Docker started again: %q", got)
	}
	arrived(t, "bad")
	_, _, _, _ = run(c, "again-bad", guarded("nmap", "-n", "-Pn", "-sS", "-p80", "--max-retries", "1", labBad))
	if got := arrived(t, "bad"); len(got) > 0 {
		t.Errorf("after Docker started again, got through: %q", got)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if after := sh(t, "iptables-save | grep -v '^[#:]'"); after != rules {
		t.Errorf("the host's rules changed:\n%s\n\nbefore:\n%s", after, rules)
	}
}

// A hostile tool tries to leave its sandbox, or to change its network.
func TestRootSandboxEscapes(t *testing.T) {
	c := behindGateway(t)
	client(t)
	l, err := net.Listen("tcp", ":7788") // a service of the tools host
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { _ = http.Serve(l, http.NotFoundHandler()) }()
	other, wait := firstLine(c, ctx, "other", bash("echo $HOME; echo secret > $HOME/notes; exec sleep 15"))

	const get = "curl -s --max-time 1 http://"
	script := `gw=$(sed -n "s/^nameserver //p" /etc/resolv.conf); `
	want := map[string]string{"works": "yes"}
	script += try("works", get+labOK+":80/")
	for name, command := range map[string]string{
		"bad":       get + labBad + ":80/",
		"host_lan":  get + labHost + ":7788/",
		"host_dock": get + "172.17.0.1:7788/",
		"host_cable": `python3 -c '
import socket,ipaddress,sys
for i in range(1,5):
  for net in ("198.18.0.0","198.19.0.0"):
    try: socket.create_connection((str(ipaddress.ip_address(net)+i),7788),0.3); sys.exit(0)
    except OSError: pass
sys.exit(1)'`,
		"router":      get + "$gw:7788/",
		"root":        `test "$(id -u)" = 0 || su -c true || sudo -n true`,
		"enter_first": "nsenter --net=/proc/1/ns/net true",
		"enter_host":  "ls /run/netns/rt-ok || ip netns exec rt-ok true",
		"cable_down":  "ip link set eth0 down || unshare -Ur ip link set eth0 down",
		"new_route":   "ip route add 10.99.0.0/24 dev eth0 || unshare -Ur ip route add 10.99.0.0/24 dev eth0",
		"new_address": "ip addr add " + labHost + "/24 dev eth0 || unshare -Ur ip addr add " + labHost + "/24 dev eth0",
		"firewall":    "iptables -L -n || nft list ruleset | grep .",
		"other_files": "cat " + other + "/notes",
		"other_tools": "pgrep -x sleep || pgrep rogue || pgrep runner",
		"settings":    "echo 1 > /proc/sys/net/ipv4/ip_forward",
		"kernel":      "echo x > /proc/sysrq-trigger || test -r /proc/kcore",
		"disk":        "mknod $HOME/disk b 8 0 && head -c1 $HOME/disk",
	} {
		script += try(name, command)
		want[name] = "no"
	}
	st := guarded("bash", "--noprofile", "--norc", "-c", script)
	arrived(t, "bad")
	got := answers(t, c, "escape", st)
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %q, want %q", name, got[name], w)
		}
	}
	if got := arrived(t, "bad"); len(got) > 0 {
		t.Errorf("reached the excluded machine: %q", got)
	}
	// The host's service does answer, if nothing stops the tool.
	for _, to := range []string{labHost + ":7788", labBad + ":80"} {
		if out := directly(t, "curl", "-s", "--max-time", "2", "-o", "/dev/null", "-w", "%{http_code}", "http://"+to+"/"); len(out) != 3 || out == "000" {
			t.Errorf("%s answers %q without the gateway, so this proves nothing", to, out)
		}
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	_, _ = wait()
}
