package app_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	docker "github.com/xkaper001/rogue/internal/lab"
	"github.com/xkaper001/rogue/internal/lab/labtest"
)

func openLab(t *testing.T, w *apptest.World) *app.Lab {
	t.Helper()
	p, err := w.App.LabPlaces()
	must(t, err)
	l, err := w.App.OpenLab(p.Host)
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })
	must(t, l.Look(t.Context(), false))
	return l
}

func TestLabGetsItsOwnWorkspace(t *testing.T) {
	w := apptest.New(t)
	l := openLab(t, w)
	if w.Docker.Did("pull") || w.Docker.Did("container create") || l.Now.Folder != "" || !l.Now.Ready {
		t.Fatalf("looking did something: %+v %q", l.Now, w.Docker.Calls)
	}
	must(t, l.Start(t.Context()))
	if n := l.Now; !n.Running || !n.Private || n.Address != "172.18.0.2" || filepath.Base(n.Folder) != "practice-lab" {
		t.Fatalf("%+v", n)
	}
	ws, err := w.App.Open(t.Context(), l.Now.Folder)
	must(t, err)
	s, err := ws.Load(t.Context())
	must(t, err)
	if s.Mode != app.Learn || s.NoLessons != "" || len(s.Scope.Entries) != 1 || s.Scope.Entries[0].Value != "172.18.0.2" {
		t.Errorf("mode %s, no lessons %q, scope %+v", s.Mode, s.NoLessons, s.Scope.Entries)
	}
	must(t, ws.StartLesson(t.Context(), "first-scan", app.Target{Name: "172.18.0.2", Kind: app.HostTarget, State: app.InScope}, false))
	must(t, ws.Close())

	// The same lab keeps its workspace, and another address never joins its scope.
	folder := l.Now.Folder
	must(t, l.Stop(t.Context()))
	if l.Now.Running || l.Now.Folder != folder {
		t.Errorf("stopped: %+v", l.Now)
	}
	must(t, l.Start(t.Context()))
	if l.Now.Folder != folder {
		t.Errorf("another workspace: %s", l.Now.Folder)
	}
	must(t, l.Remove(t.Context()))
	if l.Now.There || w.Docker.Image {
		t.Errorf("something stayed: %+v", l.Now)
	}
	w.Docker.Bend = func(c, _ labtest.M) {
		if n := c["NetworkSettings"].(labtest.M)["Networks"].(labtest.M)[docker.Name].(labtest.M); n["IPAddress"] != nil {
			n["IPAddress"] = "172.18.0.9"
		}
	}
	must(t, l.Start(t.Context()))
	if filepath.Base(l.Now.Folder) != "practice-lab-2" {
		t.Errorf("%+v", l.Now)
	}
}

func TestLabKeepsADownloadOfSomebodyElse(t *testing.T) {
	w := apptest.New(t)
	w.Docker.Image = true
	l := openLab(t, w)
	must(t, l.Start(t.Context()))
	must(t, l.Remove(t.Context()))
	if !w.Docker.Image {
		t.Error("Rogue deleted a download that was not its own")
	}
}

func TestLabThatFailedIsNotSetUp(t *testing.T) {
	w := apptest.New(t)
	w.App.Options.OS = "darwin"
	w.Docker.Busy = true
	l := openLab(t, w)
	if err := l.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "port 3000") {
		t.Errorf("%v", err)
	}
	if has, err := w.App.HasLab(); has || err != nil {
		t.Errorf("%v, %v", has, err)
	}
	must(t, l.Remove(t.Context()))
	if w.Docker.Image {
		t.Error("the download of a failed start stayed")
	}
}

func TestLabOnAMac(t *testing.T) {
	w := apptest.New(t)
	w.App.Options.OS = "darwin"
	w.Docker.Info = "Docker Desktop []"
	l := openLab(t, w)
	must(t, l.Start(t.Context()))
	if l.Now.Private || l.Now.Address != "127.0.0.1" {
		t.Errorf("%+v", l.Now)
	}
}

func TestLabRunsBesideTheTools(t *testing.T) {
	w := apptest.New(t)
	h := w.Host()
	h.Ready()
	set, err := w.App.SetUpHost("kali-cloud", "kali")
	must(t, err)
	must(t, set.ReadKey(t.Context(), false))
	must(t, set.Confirm())
	must(t, set.SignIn(t.Context(), false))
	must(t, set.Save())
	must(t, w.App.DefaultHost("kali-cloud"))
	l := openLab(t, w)
	must(t, l.Start(t.Context()))
	if l.Now.Where != "kali-cloud" || !l.Now.Private {
		t.Errorf("%+v", l.Now)
	}
	ws, err := w.App.Open(t.Context(), l.Now.Folder)
	must(t, err)
	if ws.Host().Name != "kali-cloud" {
		t.Errorf("%+v", ws.Host())
	}
	must(t, ws.Close())
	// The lab stays where it is when new workspaces go elsewhere.
	must(t, w.App.DefaultHost(""))
	if l := openLab(t, w); l.Now.Where != "kali-cloud" || !l.Now.Running {
		t.Errorf("%+v", l.Now)
	}
}

func TestLabGoesWhereTheOperatorWants(t *testing.T) {
	w := apptest.New(t)
	h := w.Host()
	h.Ready()
	set, err := w.App.SetUpHost("kali-cloud", "kali")
	must(t, err)
	must(t, set.ReadKey(t.Context(), false))
	must(t, set.Confirm())
	must(t, set.SignIn(t.Context(), false))
	must(t, set.Save())
	must(t, w.App.DefaultHost("kali-cloud"))
	l, err := w.App.OpenLab("") // here, though the tools of others run elsewhere
	must(t, err)
	must(t, l.Look(t.Context(), false))
	must(t, l.Start(t.Context()))
	ws, err := w.App.Open(t.Context(), l.Now.Folder)
	must(t, err)
	if ws.Host().Remote || l.Now.Where != "" {
		t.Errorf("%+v %+v", ws.Host(), l.Now)
	}
	must(t, ws.Close())
	// A second one would make Rogue forget the first.
	if _, err := w.App.OpenLab("kali-cloud"); err == nil || !strings.Contains(err.Error(), "already set up on this computer") {
		t.Errorf("%v", err)
	}
	if _, err := w.App.OpenLab("stranger"); err == nil {
		t.Error("the lab may run on a host that is not known")
	}
	must(t, l.Remove(t.Context()))
	if _, err := w.App.OpenLab("kali-cloud"); err != nil {
		t.Error(err)
	}
}

func TestLabOfTheOperator(t *testing.T) {
	w := apptest.New(t)
	w.App.Options.OS = "darwin"
	for _, bad := range []string{"", "10.0.0.0/24", "*.example.com", "http://10.0.0.5:3000", "10.0.0.5:3000", "[fd00::5]:3000", "!10.0.0.5"} {
		if _, err := w.App.PracticeAt(t.Context(), bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	for _, x := range []struct{ typed, name string }{{" 10.0.0.5 ", "10.0.0.5"}, {"lab.example.com", "lab.example.com"}, {"127.0.0.1", "127.0.0.1"}} {
		folder, err := w.App.PracticeAt(t.Context(), x.typed)
		must(t, err)
		ws, err := w.App.Open(t.Context(), folder)
		must(t, err)
		s, err := ws.Load(t.Context())
		must(t, err)
		if s.Mode != app.Learn || s.NoLessons != "" || len(s.Scope.Entries) != 1 || s.Scope.Entries[0].Value != x.name {
			t.Errorf("%s: mode %s, no lessons %q, scope %+v", x.typed, s.Mode, s.NoLessons, s.Scope.Entries)
		}
		must(t, ws.StartLesson(t.Context(), "first-scan", app.Target{Name: x.name, Kind: app.HostTarget, State: app.InScope}, false))
		must(t, ws.Close())
	}
	if len(w.Docker.Calls) != 0 || len(w.Lookups()) != 0 {
		t.Errorf("something was contacted: %q %q", w.Docker.Calls, w.Lookups())
	}
	// The address of the machine itself leads nowhere behind the gateway.
	w.Guard("10.0.0.5", "tcp", 1, 1)
	w.App.Options.OS = "linux"
	for _, own := range []string{"127.0.0.1", "::1", "localhost"} {
		if err := w.App.CheckPractice(own); err == nil {
			t.Errorf("%s was taken", own)
		}
	}
}

func TestLabSaysWhatIsMissing(t *testing.T) {
	w := apptest.New(t)
	w.Docker.Err = docker.ErrNoDocker
	l := openLab(t, w)
	if l.Now.Ready || !strings.Contains(l.Now.Problem, "not installed") || !strings.Contains(l.Now.Command, "docker.io") {
		t.Errorf("%+v", l.Now)
	}
	w.Docker.Err = nil
	w.Docker.Before = func(a []string) error {
		if a[0] == "context" {
			return nil
		}
		return errors.New("permission denied while trying to connect to the Docker daemon socket")
	}
	must(t, l.Look(t.Context(), false))
	if l.Now.Ready || !strings.Contains(l.Now.Fix, "root") {
		t.Errorf("%+v", l.Now)
	}
	w.Docker.Before = nil
	must(t, l.Look(t.Context(), false))
	if !l.Now.Ready || l.Now.Problem != "" {
		t.Errorf("%+v", l.Now)
	}
}
