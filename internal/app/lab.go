package app

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/lab"
)

// LabName is what the practice lab is called in Docker.
const LabName = lab.Name

// LabPort is where it answers.
const LabPort = lab.Port

const labFile = "lab.json"

// labRecord is what Rogue remembers about the practice lab.
type labRecord struct {
	Set     bool   `json:"set,omitempty"`  // it is there, as far as Rogue knows
	Host    string `json:"host,omitempty"` // empty means this computer
	Folder  string `json:"folder,omitempty"`
	Address string `json:"address,omitempty"`
	Pulled  bool   `json:"pulled,omitempty"` // Rogue downloaded it, so Rogue may delete it
}

// LabNow is the practice lab as it was found.
type LabNow struct {
	Where   string // the computer it runs on, or empty for this one
	Private bool   // on a network of its own, which leads nowhere
	Ready   bool   // Docker can run it
	Problem string // why not, or what is wrong with the lab
	Fix     string // what helps
	Command string // and how to do it
	Image   bool   // downloaded already
	There   bool
	Running bool
	Address string
	Folder  string // its workspace, once there is one
}

// Lab is a way to the practice lab. Close it afterwards.
type Lab struct {
	a     *App
	link  HostLink
	user  string
	local bool
	lab   *lab.Lab
	Now   LabNow
}

func (a *App) labRecord() (r labRecord, err error) {
	a.files.Lock()
	defer a.files.Unlock()
	err = readFile(labFile, &r)
	return r, err
}

func (a *App) saveLab(r labRecord) error {
	a.files.Lock()
	defer a.files.Unlock()
	return writeFile(labFile, r)
}

// HasLab reports whether the practice lab was set up, without looking.
func (a *App) HasLab() (bool, error) {
	r, err := a.labRecord()
	return r.Set, err
}

// OpenLab finds the computer for the practice lab: where it runs already, or
// where new workspaces run their tools. It contacts nobody.
func (a *App) OpenLab() (*Lab, error) {
	r, err := a.labRecord()
	if err != nil {
		return nil, err
	}
	list, err := a.Hosts()
	if err != nil {
		return nil, err
	}
	find := func(name string) int { return slices.IndexFunc(list, func(h ToolsHost) bool { return h.Name == name }) }
	name := a.defaultHost()
	if r.Set && (r.Host == "" || find(r.Host) >= 0) {
		name = r.Host
	}
	l := &Lab{a: a, lab: &lab.Lab{Wait: time.Second}}
	l.Now.Where = name
	if name == "" {
		l.local = cmp.Or(a.Options.OS, runtime.GOOS) != "linux"
		if l.lab.Docker = a.Docker; a.Docker == nil {
			l.lab.Docker = lab.Here
		}
	} else if i := find(name); i < 0 {
		return nil, errors.New("the tools host " + name + " is not in your list any more")
	} else {
		l.user = list[i].User
		if l.link, err = a.reach(hosts.Host{Name: name, User: l.user}); err != nil {
			return nil, err
		}
		l.lab.Docker = l.link.Docker
	}
	l.lab.Local, l.Now.Private = l.local, !l.local
	return l, nil
}

// Close ends the connection. The lab goes on.
func (l *Lab) Close() error {
	if l.link == nil {
		return nil
	}
	return l.link.Close()
}

// Look says how things are, and changes nothing. Free says that the terminal is
// free, because ssh may ask for a password.
func (l *Lab) Look(ctx context.Context, free bool) error {
	if l.link != nil {
		var t *hosts.Terminal
		if free {
			t = theTerminal()
		}
		if err := l.link.SignIn(ctx, t); err != nil {
			return err
		}
	}
	s, err := l.lab.Look(ctx)
	return l.found(ctx, s, err)
}

// found keeps what was seen, and explains what is wrong.
func (l *Lab) found(ctx context.Context, s lab.State, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	r, err2 := l.a.labRecord()
	if err2 != nil {
		return err2
	}
	n := &l.Now
	n.Image, n.There, n.Running, n.Address = s.Image, s.There, s.Running, s.Address
	n.Ready, n.Problem, n.Fix, n.Command, n.Folder = true, "", "", "", ""
	if r.Host == n.Where && isWorkspace(r.Folder) && (!s.Running || r.Address == s.Address) {
		n.Folder = r.Folder
	}
	if err == nil {
		return nil
	}
	n.Problem = strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."
	switch where := cmp.Or(n.Where, "this computer"); {
	case errors.Is(err, lab.ErrNoDocker):
		n.Ready, n.Problem = false, "Docker is not installed on "+where+"."
		n.Fix, n.Command = "Rogue never installs it by itself. On Kali, Debian and Ubuntu, this does:", "sudo apt install docker.io"
		if l.local {
			n.Fix, n.Command = "Rogue never installs it by itself. Get Docker Desktop, open it once, then look again:", "https://docs.docker.com/desktop/"
		}
	case errors.Is(err, lab.ErrOff):
		n.Ready, n.Problem = false, "Docker is installed on "+where+", but it is not running."
		n.Fix, n.Command = "Start it, then look again:", "sudo systemctl start docker"
		if l.local {
			n.Fix, n.Command = "Open the app that brings Docker, such as Docker Desktop, then look again.", ""
		}
	case errors.Is(err, lab.ErrNoRights):
		n.Ready, n.Problem = false, "Your user may not use Docker on "+where+"."
		n.Fix, n.Command = "This allows it from the next time you sign in there. Whoever may use Docker can do everything that root can.", "sudo usermod -aG docker "+cmp.Or(l.user, "$USER")
	case errors.Is(err, lab.ErrElsewhere), errors.Is(err, lab.ErrHidden):
		n.Ready = false
	}
	return nil
}

func isWorkspace(dir string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, ".rogue"))
	return err == nil
}

// Start downloads and starts the lab, and makes a workspace for it. The
// operator must have said yes.
func (l *Lab) Start(ctx context.Context) error {
	r, err := l.a.labRecord()
	if err != nil {
		return err
	}
	had := l.Now.Image
	// Written first, so that a lab that Rogue made is never forgotten.
	was := r
	r.Set, r.Pulled = true, r.Pulled || !had
	if r.Host != l.Now.Where {
		r = labRecord{Set: true, Host: l.Now.Where, Pulled: !had}
	}
	if err := l.a.saveLab(r); err != nil {
		return err
	}
	s, err := l.lab.Start(ctx)
	if err != nil {
		// What is left is remembered, and nothing else.
		r.Set = s.There
		if !had && !s.Image {
			r.Pulled = was.Pulled && was.Host == r.Host
		}
		return errors.Join(err, l.a.saveLab(r))
	}
	if r.Address != s.Address || !isWorkspace(r.Folder) {
		// Another address needs another workspace: Rogue never widens a scope.
		d := NewDraft()
		d.Name, d.Permission, d.Targets = freeName("practice-lab"), "own_lab", []Rule{{Value: s.Address}}
		if r.Folder, err = l.a.create(ctx, *d, Learn, r.Host); err != nil {
			return err
		}
		r.Address = s.Address
		if err := l.a.saveLab(r); err != nil {
			return err
		}
	}
	return l.found(ctx, s, nil)
}

func freeName(name string) string {
	try := name
	for i := 2; CheckName(try) != nil && i < 1000; i++ {
		try = name + "-" + strconv.Itoa(i)
	}
	return try
}

// Stop stops the lab. It can start again.
func (l *Lab) Stop(ctx context.Context) error {
	if err := l.lab.Stop(ctx); err != nil {
		return err
	}
	return l.Look(ctx, false)
}

// Remove deletes the lab, and the download if it was Rogue's. The workspace
// stays.
func (l *Lab) Remove(ctx context.Context) error {
	r, err := l.a.labRecord()
	if err != nil {
		return err
	}
	if err := l.lab.Remove(ctx, r.Pulled && r.Host == l.Now.Where); err != nil {
		return err
	}
	if r.Host == l.Now.Where {
		r.Set, r.Pulled = false, false
		if err := l.a.saveLab(r); err != nil {
			return err
		}
	}
	return l.Look(ctx, false)
}

// ByHand lists the commands that stop and remove the lab without Rogue.
func (l *Lab) ByHand() (stop, remove string) {
	return "docker stop " + LabName, "docker rm -f " + LabName + " && docker network rm " + LabName
}
