package runner

import (
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/lab"
	"github.com/xkaper001/rogue/internal/scope"
)

// The real practice lab: tools behind the gateway reach it, a machine on the
// same network as this computer does not, and it reaches nobody.
func TestRootPracticeLab(t *testing.T) {
	live(t, true)
	l := &lab.Lab{Docker: lab.Here, Wait: time.Second}
	t.Cleanup(func() {
		if err := l.Remove(ctx, true); err != nil {
			t.Error(err)
		}
		if left := sh(t, "docker ps -aq --filter name="+lab.Name+"; docker network ls -q --filter name="+lab.Name); left != "" {
			t.Errorf("left behind: %q", left)
		}
	})
	s, err := l.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v", s)
	client(t)
	page := "http://" + s.Address + ":" + lab.Port + "/"

	c, _ := asRoot(t)
	allow := scope.Gateway{Allow: []scope.Way{{Range: scope.Single(netip.MustParseAddr(s.Address))}}}
	if err := c.Allow(ctx, Allow{Number: 1, Scope: allow}); err != nil {
		t.Fatal(err)
	}
	if out, errs, end, err := run(c, "page", guarded("curl", "-sS", "--max-time", "10", page)); err != nil || !strings.Contains(out, "OWASP Juice Shop") {
		t.Errorf("tools do not reach the lab: %+v, %v\n%s", end, err, errs)
	}
	if out, _, _, err := run(c, "scan", guarded("nmap", "-n", "-Pn", "-sS", "-p", "80,3000", s.Address)); err != nil || ports(out) != "80/tcp closed; 3000/tcp open" {
		t.Errorf("%q, %v", ports(out), err)
	}

	// A neighbour that sends everything through this computer. While the gateway
	// is up, this computer passes traffic on, which makes it harder.
	near := func(script string) error {
		return exec.Command("ip", "netns", "exec", "rt-bad", "bash", "-c", script).Run()
	}
	if err := near("curl -s --max-time 3 -o /dev/null http://" + labOK + "/"); err != nil {
		t.Errorf("the neighbour has no network, so this proves nothing: %v", err)
	}
	if err := near("curl -s --max-time 3 -o /dev/null " + page); err == nil {
		t.Error("a neighbour reaches the practice lab")
	}
	if err := near("curl -s --max-time 3 -o /dev/null http://" + labHost + ":" + lab.Port + "/"); err == nil {
		t.Error("this computer offers the practice lab to its network")
	}

	// Whoever takes over the shop cannot go on from there.
	arrived(t, "ok")
	out := func(address string) error {
		_, err := lab.Here(ctx, "exec", lab.Name, "/nodejs/bin/node", "-e",
			`fetch("http://`+address+`/",{signal:AbortSignal.timeout(3000)}).then(()=>process.exit(0),()=>process.exit(1))`)
		return err
	}
	if err := out("127.0.0.1:" + lab.Port); err != nil {
		t.Errorf("nothing can be asked from inside, so this proves nothing: %v", err)
	}
	if err := out(labOK); err == nil {
		t.Error("the practice lab reaches another machine")
	}
	if got := arrived(t, "ok"); len(got) > 0 {
		t.Errorf("the practice lab sent %q", got)
	}

	if err := l.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if now, err := l.Look(ctx); err != nil || now.Running || !now.There {
		t.Errorf("stopped: %+v, %v", now, err)
	}
	if again, err := l.Start(ctx); err != nil || again.Address != s.Address {
		t.Errorf("again: %+v, %v", again, err)
	}
	if out, errs, _, err := run(c, "again", guarded("curl", "-sS", "--max-time", "10", page)); err != nil || !strings.Contains(out, "OWASP Juice Shop") {
		t.Errorf("after a restart of the lab: %v\n%s", err, errs)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}
