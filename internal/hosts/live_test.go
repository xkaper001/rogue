package hosts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/askpass"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/scope"
)

// These use a real SSH server that listens only on the machine they run on, and
// put a real runner there. They run only on the throwaway machines that check
// every push, never on a person's own computer.
func live(t *testing.T) {
	t.Helper()
	if os.Getenv("ROGUE_LIVE_TESTS") != "1" || os.Getenv("CI") != "true" || runtime.GOOS != "linux" {
		t.Skip("runs only in the automatic checks, on Linux")
	}
}

// server is a tools host on this machine, with a name in the SSH settings.
type server struct {
	t    *testing.T
	dir  string
	port int
	cmd  *exec.Cmd
}

func must(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func serve(t *testing.T) *server {
	t.Helper()
	live(t)
	s := &server{t: t, dir: t.TempDir()}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.port = l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	must(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(s.dir, "me"))
	s.newKey()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(me.HomeDir, ".ssh", "config")
	before, readErr := os.ReadFile(settings)
	t.Cleanup(func() {
		if readErr != nil {
			_ = os.Remove(settings)
		} else {
			_ = os.WriteFile(settings, before, 0o600)
		}
	})
	// The settings ask for everything that Rogue must refuse.
	text := fmt.Sprintf("Host rogue-test\n HostName 127.0.0.1\n Port %d\n IdentityFile %s\n IdentitiesOnly yes\n ForwardAgent yes\n ForwardX11 yes\n RemoteForward 127.0.0.1:0 127.0.0.1:%d\n PermitLocalCommand yes\n LocalCommand touch %s\n",
		s.port, filepath.Join(s.dir, "me"), s.port, filepath.Join(s.dir, "local-command"))
	if err := errors.Join(os.MkdirAll(filepath.Dir(settings), 0o700), os.WriteFile(settings, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
	s.up()
	t.Cleanup(s.down)
	return s
}

func (s *server) newKey() {
	_ = os.Remove(filepath.Join(s.dir, "host"))
	must(s.t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(s.dir, "host"))
}

func (s *server) up() {
	s.t.Helper()
	conf := filepath.Join(s.dir, "sshd_config")
	text := fmt.Sprintf("ListenAddress 127.0.0.1:%d\nHostKey %s\nAuthorizedKeysFile %s\nPidFile none\nUsePAM no\nStrictModes no\nPasswordAuthentication no\nAllowAgentForwarding yes\nAllowTcpForwarding yes\n",
		s.port, filepath.Join(s.dir, "host"), filepath.Join(s.dir, "me.pub"))
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
	s.cmd = exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", conf)
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	for range 200 {
		if c, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(s.port)); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatal("the SSH server did not start")
}

// down stops the server and cuts everyone who is signed in through it.
func (s *server) down() {
	if s.cmd == nil {
		return
	}
	// Everything below it too: a signed-in connection has processes of its own.
	all := []string{strconv.Itoa(s.cmd.Process.Pid)}
	for i := 0; i < len(all); i++ {
		out, _ := exec.Command("pgrep", "-P", all[i]).Output()
		all = append(all, strings.Fields(string(out))...)
	}
	_ = exec.Command("kill", append([]string{"-KILL"}, all...)...).Run()
	_ = s.cmd.Wait()
	s.cmd = nil
}

// terminal lets sudo and ssh ask, as Rogue's screens do. Here neither needs a
// password, so nobody may be asked.
func (s *server) terminal() *Terminal {
	return &Terminal{Ask: func(_ context.Context, q askpass.Question) (askpass.Secret, error) {
		s.t.Errorf("a password was asked for: %+v", q)
		return nil, askpass.ErrCancelled
	}}
}

func TestLiveSignIn(t *testing.T) {
	s := serve(t)
	c := conn(t, Host{Name: "rogue-test"})
	k, err := c.ReadKey(ctx, nil)
	if err != nil || k.Known || k.Changed {
		t.Fatalf("%+v, %v", k, err)
	}
	if want := must(t, "ssh-keygen", "-l", "-f", filepath.Join(s.dir, "host.pub")); !strings.Contains(want, k.Fingerprint) {
		t.Errorf("%s is not in %s", k.Fingerprint, want)
	}
	if err := errors.Join(c.Confirm(k), c.SignIn(ctx, nil)); err != nil {
		t.Fatal(err)
	}
	if !c.Alive(ctx) {
		t.Error("there is no shared connection")
	}
	out, err := c.script(ctx, nil, `echo "agent=$SSH_AUTH_SOCK display=$DISPLAY"`)
	if err != nil || out != "agent= display=\n" {
		t.Errorf("%q, %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "local-command")); err == nil {
		t.Error("the local command ran")
	}
	if n := strings.Count(must(t, "ss", "-Htln", "src", "127.0.0.1"), "127.0.0.1"); n > 0 {
		t.Logf("listening on this machine:\n%s", must(t, "ss", "-Htlnp", "src", "127.0.0.1"))
	}
	r, err := c.Look(ctx)
	if err != nil || r.Problem() != "" || r.Root || !r.NoPass || r.Address == "" {
		t.Errorf("%+v, %v", r, err)
	}
	// The host is set up again.
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	s.down()
	s.newKey()
	s.up()
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.SignIn(ctx, nil); !errors.Is(err, ErrChangedKey) {
		t.Errorf("signed in to a host with another key: %v", err)
	}
	if k, err := c.ReadKey(ctx, nil); err != nil || !k.Changed {
		t.Errorf("%+v, %v", k, err)
	}
	s.down()
	if err := c.SignIn(ctx, nil); !errors.Is(err, ErrUnreachable) {
		t.Errorf("%v", err)
	}
}

// attackOverSSH checks that a gateway that was set up through SSH holds too. The
// made-up client is one network namespace with an allowed and an excluded
// address. It writes down who connects to the excluded one.
func attackOverSSH(t *testing.T, cl *runner.Client) {
	t.Helper()
	const allowed, excluded = "10.76.0.5", "10.76.0.10"
	seen := filepath.Join(t.TempDir(), "seen")
	if err := os.WriteFile(seen, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("sudo", "bash", "-c", "ip netns pids rs-client | xargs -r kill; ip netns del rs-client; ip link del rs-lan").Run()
	})
	const recorder = `
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
s.bind(("eth0", 0))
f = open(sys.argv[1], "w", buffering=1)
f.write("ready\n")
while True:
    p = s.recv(4000)
    if p[16:20] == socket.inet_aton(sys.argv[2]): f.write("packet, protocol %d\n" % p[9])
`
	must(t, "sudo", "bash", "-euc", `
ip netns add rs-client
ip link add rs-lan type veth peer name eth0 netns rs-client
ip addr add 10.76.0.1/24 dev rs-lan
ip link set rs-lan up
ip -n rs-client link set lo up
ip -n rs-client addr add $2/24 dev eth0
ip -n rs-client addr add $3/24 dev eth0
ip -n rs-client link set eth0 up
ip -n rs-client route add default via 10.76.0.1
cd /mnt
setsid ip netns exec rs-client python3 -m http.server 80 </dev/null >/dev/null 2>&1 &
setsid ip netns exec rs-client python3 -c "$0" $1 $3 </dev/null >/dev/null 2>&1 &
for i in $(seq 100); do
  [ -s $1 ] && ip netns exec rs-client ss -Hltn | grep -q ':80 ' && exit 0; sleep 0.1
done
exit 1`, recorder, seen, allowed, excluded)
	packets := func() int {
		time.Sleep(300 * time.Millisecond)
		b, err := os.ReadFile(seen)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "packet")
	}
	all, _ := scope.ParseCIDR("10.76.0.0/24")
	pass := scope.Gateway{Allow: []scope.Way{{Range: all}}, Block: []scope.Range{scope.Single(netip.MustParseAddr(excluded))}}
	// The allowed address must answer, or a broken network would pass.
	answers := "curl -sf --max-time 3 -o /dev/null http://" + allowed + "/ || exit 99; "
	for i, attack := range []string{
		"curl -s --max-time 3 http://" + excluded + "/; true",
		"nmap -n -Pn --max-retries 1 --host-timeout 15s -sT -p 80 " + excluded,
		"nmap -n -Pn --max-retries 1 --host-timeout 15s -sS -p 80 " + excluded,
		"nmap -n -Pn --max-retries 1 --host-timeout 15s -sU -p 53 " + excluded,
	} {
		id := fmt.Sprint("attack-", i)
		var out bytes.Buffer
		end, err := cl.Run(ctx, id, runner.Start{
			Argv: []string{"bash", "--norc", "-c", answers + attack}, RawSockets: true, Rate: 300, TimeLimit: 40 * time.Second,
			Allow: &runner.Allow{Number: 1, Scope: pass},
		}, &out, &out, nil)
		if err != nil || end.Reason != runner.Exited || end.Exit != 0 {
			t.Errorf("%s: %+v, %v\n%s", attack, end, err, out.String())
		}
		if len(end.Blocked) == 0 {
			t.Errorf("%s: nothing is noted as blocked", attack)
		}
		if n := packets(); n > 0 {
			t.Fatalf("%s: %d packets got through", attack, n)
		}
	}
	must(t, "curl", "-sf", "--max-time", "3", "-o", "/dev/null", "http://"+excluded+"/")
	if packets() == 0 {
		t.Error("nothing arrives without the gateway either, so this proves nothing")
	}
}

func TestLiveRunnerOnAHost(t *testing.T) {
	s := serve(t)
	c := conn(t, Host{Name: "rogue-test"})
	k, err := c.ReadKey(ctx, nil)
	if err := errors.Join(err, c.Confirm(k), c.SignIn(ctx, nil)); err != nil {
		t.Fatal(err)
	}
	built := t.TempDir()
	must(t, "../../scripts/runners.sh", built)
	p, err := programIn(built, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Look(ctx)
	if err != nil || r.Needs(p) != Install {
		t.Fatalf("%+v, %v", r, err)
	}
	wrong := p
	wrong.SHA256 = strings.Repeat("0", 64)
	if err := c.Install(ctx, s.terminal(), wrong); err == nil {
		t.Error("a runner with the wrong hash was sent")
	}
	// Anyone who may change /opt could swap the runner, which starts as root.
	mode := strings.TrimSpace(must(t, "stat", "-c", "%a", "/opt"))
	t.Cleanup(func() {
		must(t, "sudo", "rm", "-rf", "/opt/rogue")
		must(t, "sudo", "chmod", mode, "/opt")
	})
	must(t, "sudo", "chmod", "777", "/opt")
	if err := c.Install(ctx, s.terminal(), p); err == nil {
		t.Error("the runner was put where others can change it")
	}
	if r, err = c.Look(ctx); err != nil || r.Needs(p) != Install {
		t.Errorf("%+v, %v", r, err)
	}
	must(t, "sudo", "chmod", "755", "/opt")
	if err := c.Install(ctx, s.terminal(), p); err != nil {
		t.Fatal(err)
	}
	if r, err = c.Look(ctx); err != nil || r.Needs(p) != Nothing {
		t.Fatalf("%+v, %v", r, err)
	}
	if got := strings.TrimSpace(must(t, "stat", "-c", "%u %g %a", runnerPath)); got != "0 0 755" {
		t.Errorf("the runner belongs to %s", got)
	}
	if left, _ := filepath.Glob("/tmp/rogue-????????"); len(left) != 0 {
		t.Errorf("left in /tmp: %v", left)
	}

	const ws = "abcdefghijklmnop0123456789"
	if _, err := runner.Join(ctx, ws, c.Dial(ws), nil); !errors.Is(err, runner.ErrNone) {
		t.Errorf("%v", err)
	}
	if err := c.Start(ctx, s.terminal(), ws); err != nil {
		t.Fatal(err)
	}
	var lost, back atomic.Int32
	cl, err := runner.Join(ctx, ws, c.Dial(ws), func(up bool) {
		if up {
			back.Add(1)
		} else {
			lost.Add(1)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if on, why := cl.Gateway(); !on {
		t.Errorf("no gateway: %s", why)
	}
	// The network drops in the middle of a scan that keeps writing.
	st := runner.Start{Argv: []string{"bash", "--norc", "-c", "for i in $(seq 1 200); do echo line $i; sleep 0.05; done"}, TimeLimit: time.Minute}
	var out bytes.Buffer
	type result struct {
		end runner.End
		err error
	}
	done := make(chan result, 1)
	begun := make(chan struct{})
	go func() {
		end, err := cl.Run(ctx, "a-1", st, &out, &out, func(runner.Tool) { close(begun) })
		done <- result{end, err}
	}()
	<-begun
	time.Sleep(time.Second)
	s.down()
	for range 60 * 50 {
		if lost.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lost.Load() == 0 {
		t.Fatal("nobody noticed that the connection is gone")
	}
	time.Sleep(2 * time.Second)
	s.up()
	cl.Hurry()
	select {
	case got := <-done:
		if got.err != nil || got.end.Reason != runner.Exited || strings.Count(out.String(), "\n") != 200 || !strings.HasSuffix(out.String(), "line 200\n") {
			t.Errorf("%+v, %v, %d lines", got.end, got.err, strings.Count(out.String(), "\n"))
		}
	case <-time.After(90 * time.Second):
		t.Fatal("Rogue did not find its way back")
	}
	if back.Load() == 0 {
		t.Error("nobody heard that the connection is back")
	}
	attackOverSSH(t, cl)
	if err := errors.Join(cl.Delete("a-1"), cl.Close()); err != nil {
		t.Error(err)
	}
	for range 100 {
		var again *runner.Client
		if again, err = runner.Join(ctx, ws, c.Dial(ws), nil); errors.Is(err, runner.ErrNone) {
			break
		} else if err == nil {
			_ = again.Close() // it was just ending, and staying connected would keep it up
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !errors.Is(err, runner.ErrNone) {
		t.Errorf("the runner did not end: %v", err)
	}
	if out := must(t, "sh", "-c", c.quotedStop()); !strings.Contains(out, "Nothing is running") {
		t.Errorf("%q", out)
	}
}

// quotedStop runs the emergency stop as a person would type it, past the host
// key that only Rogue knows.
func (c *Conn) quotedStop() string {
	return strings.Replace(c.StopCommand(), "ssh ", "ssh "+quote("-oUserKnownHostsFile="+quoteOption(c.pin()))+" ", 1)
}
