package lab_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/lab"
	"github.com/xkaper001/rogue/internal/lab/labtest"
)

var ctx = context.Background()

func TestLabOnLinuxHasNoWayIn(t *testing.T) {
	d := labtest.New()
	l := &lab.Lab{Docker: d.Run}
	if s, err := l.Look(ctx); err != nil || s != (lab.State{}) {
		t.Fatalf("before: %+v, %v", s, err)
	}
	if d.Did("pull") || d.Did("network create") || d.Did("container create") {
		t.Fatalf("looking changed something: %q", d.Calls)
	}
	s, err := l.Start(ctx)
	if err != nil || !s.Running || s.Address != "172.18.0.2" {
		t.Fatalf("%+v, %v", s, err)
	}
	all := strings.Join(d.Calls, "\n")
	for _, bad := range []string{"--publish", " -p ", "--privileged", "--volume ", "docker.sock", "latest", "--network host"} {
		if strings.Contains(all, bad) {
			t.Errorf("used %s:\n%s", bad, all)
		}
	}
	for _, want := range []string{"--internal", "--cap-drop ALL", "no-new-privileges", "--restart no", "pull --quiet " + lab.Image} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s:\n%s", want, all)
		}
	}
}

func TestLabOnAMacAnswersOnlyThisComputer(t *testing.T) {
	d := labtest.New()
	d.Info = `Docker Desktop ["name=seccomp"]`
	l := &lab.Lab{Docker: d.Run, Local: true}
	s, err := l.Start(ctx)
	if err != nil || s.Address != "127.0.0.1" {
		t.Fatalf("%+v, %v", s, err)
	}
	if !strings.Contains(strings.Join(d.Calls, "\n"), "--publish 127.0.0.1:3000:3000") {
		t.Errorf("%q", d.Calls)
	}
}

// Whatever Docker made of it, a lab that others could reach never stays.
func TestUnsafeLabNeverStays(t *testing.T) {
	host := func(c labtest.M) labtest.M { return c["HostConfig"].(labtest.M) }
	net := func(c labtest.M) labtest.M { return c["NetworkSettings"].(labtest.M) }
	everybody := func(ip string) labtest.M {
		return labtest.M{"3000/tcp": []labtest.M{{"HostIp": ip, "HostPort": "3000"}}}
	}
	for name, x := range map[string]struct {
		local bool
		bend  func(c, n labtest.M)
	}{
		"open to all":            {true, func(c, _ labtest.M) { host(c)["PortBindings"] = everybody("0.0.0.0") }},
		"open to all, unsaid":    {true, func(c, _ labtest.M) { host(c)["PortBindings"] = everybody("") }},
		"open to all over IPv6":  {true, func(c, _ labtest.M) { host(c)["PortBindings"] = everybody("::") }},
		"open once it runs":      {true, func(c, _ labtest.M) { net(c)["Ports"] = everybody("0.0.0.0") }},
		"open on Linux":          {false, func(c, _ labtest.M) { host(c)["PortBindings"] = everybody("127.0.0.1") }},
		"every port":             {false, func(c, _ labtest.M) { host(c)["PublishAllPorts"] = true }},
		"the computer's network": {false, func(c, _ labtest.M) { host(c)["NetworkMode"] = "host" }},
		"a second network":       {false, func(c, _ labtest.M) { net(c)["Networks"].(labtest.M)["bridge"] = labtest.M{} }},
		"a network that leads out": {false, func(_, n labtest.M) {
			if n != nil {
				n["Internal"] = false
			}
		}},
		"all rights":       {false, func(c, _ labtest.M) { host(c)["Privileged"] = true }},
		"files":            {false, func(c, _ labtest.M) { host(c)["Binds"] = []string{"/:/host"} }},
		"another program":  {false, func(c, _ labtest.M) { c["Config"].(labtest.M)["Image"] = "evil" }},
		"a public address": {false, func(c, _ labtest.M) { net(c)["Networks"] = labtest.M{lab.Name: labtest.M{"IPAddress": "203.0.113.9"}} }},
		"somebody else's address": {false, func(c, _ labtest.M) {
			net(c)["Networks"] = labtest.M{lab.Name: labtest.M{"IPAddress": "192.168.1.1"}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			d := labtest.New()
			d.Bend = x.bend
			s, err := (&lab.Lab{Docker: d.Run, Local: x.local}).Start(ctx)
			if err == nil || s.Running {
				t.Errorf("it runs: %+v", s)
			}
			if c, n, _ := d.Has(); c || n {
				t.Errorf("something stayed: container %v, network %v (%v)", c, n, err)
			}
		})
	}
}

// Somebody opened Rogue's lab to the network after it was made.
func TestChangedLabIsMadeAgain(t *testing.T) {
	d := labtest.New()
	l := &lab.Lab{Docker: d.Run}
	if _, err := l.Start(ctx); err != nil {
		t.Fatal(err)
	}
	d.Bend = func(c, _ labtest.M) { c["HostConfig"].(labtest.M)["PublishAllPorts"] = true }
	if err := l.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	d.Bend = nil
	if s, err := l.Look(ctx); err == nil || s.Running {
		t.Errorf("%+v, %v", s, err)
	}
	if s, err := l.Start(ctx); err != nil || !s.Running || !d.Did("container rm") {
		t.Errorf("%+v, %v", s, err)
	}
}

func TestLabLeavesOthersAlone(t *testing.T) {
	d := labtest.New()
	d.Put()
	l := &lab.Lab{Docker: d.Run}
	_, err1 := l.Start(ctx)
	for _, err := range []error{err1, l.Stop(ctx), l.Remove(ctx, true)} {
		if err == nil || !strings.Contains(err.Error(), "did not make") {
			t.Errorf("%v", err)
		}
	}
	for _, c := range []string{"container rm", "container stop", "network rm", "container start", "image rm"} {
		if d.Did(c) {
			t.Errorf("did %s", c)
		}
	}
}

func TestLabNeedsADockerOfItsOwnComputer(t *testing.T) {
	for name, x := range map[string]struct {
		change func(*labtest.Docker)
		want   error
	}{
		"missing":          {func(d *labtest.Docker) { d.Err = lab.ErrNoDocker }, lab.ErrNoDocker},
		"another computer": {func(d *labtest.Docker) { d.Context = "ssh://root@203.0.113.5" }, lab.ErrElsewhere},
		"over TCP":         {func(d *labtest.Docker) { d.Context = "tcp://127.0.0.1:2375" }, lab.ErrElsewhere},
		"rootless":         {func(d *labtest.Docker) { d.Info = `Debian ["name=rootless"]` }, lab.ErrHidden},
		"virtual machine":  {func(d *labtest.Docker) { d.Info = `Docker Desktop []` }, lab.ErrHidden},
		"off": {func(d *labtest.Docker) {
			d.Before = func(a []string) error {
				if a[0] == "context" {
					return nil
				}
				return errors.New("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
			}
		}, lab.ErrOff},
		"no rights": {func(d *labtest.Docker) {
			d.Before = func(a []string) error {
				if a[0] == "context" {
					return nil
				}
				return errors.New("permission denied while trying to connect to the Docker daemon socket")
			}
		}, lab.ErrNoRights},
	} {
		t.Run(name, func(t *testing.T) {
			d := labtest.New()
			x.change(d)
			if _, err := (&lab.Lab{Docker: d.Run}).Start(ctx); !errors.Is(err, x.want) {
				t.Errorf("%v", err)
			}
			if d.Did("pull") || d.Did("container") || d.Did("network") {
				t.Errorf("did %q", d.Calls)
			}
		})
	}
}

func TestLabStopsStartsAndGoes(t *testing.T) {
	d := labtest.New()
	l := &lab.Lab{Docker: d.Run}
	if _, err := l.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if s, err := l.Look(ctx); err != nil || !s.There || s.Running {
		t.Errorf("stopped: %+v, %v", s, err)
	}
	if s, err := l.Start(ctx); err != nil || !s.Running {
		t.Errorf("again: %+v, %v", s, err)
	}
	if err := l.Remove(ctx, false); err != nil || !d.Image {
		t.Errorf("%v, image %v", err, d.Image)
	}
	if c, n, _ := d.Has(); c || n {
		t.Error("something stayed")
	}
	if err := l.Remove(ctx, true); err != nil || d.Image {
		t.Errorf("%v, image %v", err, d.Image)
	}
}

func TestLabGivesUpCleanly(t *testing.T) {
	d := labtest.New()
	d.Busy = true
	_, err := (&lab.Lab{Docker: d.Run, Local: true}).Start(ctx)
	if err == nil || !strings.Contains(err.Error(), "port 3000") {
		t.Errorf("%v", err)
	}
	if c, n, _ := d.Has(); c || n {
		t.Error("something stayed")
	}

	// The operator changes their mind during the start.
	d = labtest.New()
	c, cancel := context.WithCancel(ctx)
	d.Before = func(a []string) error {
		if len(a) > 3 && a[3] == "start" {
			cancel()
		}
		return nil
	}
	if _, err := (&lab.Lab{Docker: d.Run}).Start(c); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if c, n, _ := d.Has(); c || n {
		t.Error("something stayed after giving up")
	}

	d = labtest.New()
	d.Closed = true
	if _, err := (&lab.Lab{Docker: d.Run}).Start(ctx); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("%v", err)
	}
}
