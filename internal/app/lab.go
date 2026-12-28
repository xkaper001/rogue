package app

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/hosts"
	"github.com/xkaper001/rogue/internal/lab"
	"github.com/xkaper001/rogue/internal/scope"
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

// LabPlaces is where the practice lab runs, or could run. An empty name is this
// computer.
type LabPlaces struct {
	Set   bool     // it is set up at Host already
	Host  string   // otherwise where new workspaces run their tools
	Hosts []string // the known tools hosts
}

// LabPlaces lists them. It contacts nobody.
func (a *App) LabPlaces() (LabPlaces, error) {
	r, err1 := a.labRecord()
	list, err2 := a.Hosts()
	p := LabPlaces{Host: a.defaultHost()}
	for _, h := range list {
		p.Hosts = append(p.Hosts, h.Name)
	}
	if r.Set && (r.Host == "" || slices.Contains(p.Hosts, r.Host)) {
		p.Set, p.Host = true, r.Host
	}
	return p, errors.Join(err1, err2)
}

// OpenLab is the way to the practice lab on a computer. There is only one lab,
// so another computer has to wait until it is removed. It contacts nobody.
func (a *App) OpenLab(name string) (*Lab, error) {
	places, err := a.LabPlaces()
	if err != nil {
		return nil, err
	}
	if places.Set && places.Host != name {
		return nil, errors.New("the practice lab is already set up on " + cmp.Or(places.Host, "this computer") + ". Remove it there first")
	}
	list, err := a.Hosts()
	if err != nil {
		return nil, err
	}
	find := func(name string) int { return slices.IndexFunc(list, func(h ToolsHost) bool { return h.Name == name }) }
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
		if r.Folder, err = l.a.create(ctx, *d, Learn, r.Host, nil); err != nil {
			return err
		}
		r.Address = s.Address
		if err := l.a.saveLab(r); err != nil {
			return err
		}
	}
	return l.found(ctx, s, nil)
}

// PracticeAt makes a workspace for a lab that the operator runs, and returns its
// folder. Its tools run where those of any new workspace do. Rogue contacts
// nobody, and never starts, stops or checks that lab.
func (a *App) PracticeAt(ctx context.Context, address string) (string, error) {
	host := a.defaultHost()
	rule, err := a.practiceRule(address, host)
	if err != nil {
		return "", err
	}
	d := NewDraft()
	d.Name, d.Permission, d.Targets = freeName("practice-lab"), string(scope.OwnLab), []Rule{rule}
	return a.create(ctx, *d, Learn, host, nil)
}

// CheckPractice says why an address cannot be that of a lab.
func (a *App) CheckPractice(address string) error {
	_, err := a.practiceRule(address, a.defaultHost())
	return err
}

// practiceRule reads the address of a lab, for tools on this host. Lessons are
// about a whole machine, so a page, a port or a range does not fit.
func (a *App) practiceRule(text, tools string) (Rule, error) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "://") {
		return Rule{}, errors.New("give only the address or name of the machine, without http:// or a port")
	}
	if host, port, err := net.SplitHostPort(text); err == nil && host != "" && port != "" {
		return Rule{}, errors.New("give only " + host + ", without the port")
	}
	e, err := ParseRule(text, false)
	if err != nil {
		return Rule{}, err
	}
	if !SingleAddress(e) && !SingleName(e) {
		return Rule{}, errors.New("a practice lab is one machine, not a range")
	}
	at, err := netip.ParseAddr(e.Value)
	if own := err == nil && at.IsLoopback() || e.Value == "localhost" || strings.HasSuffix(e.Value, ".localhost"); own {
		// Behind the gateway that is the tool's own empty network, and on a tools
		// host it is another computer than the operator may think.
		if guarded, _ := a.Options.Gateway(); guarded || tools != "" {
			return Rule{}, errors.New("your tools cannot reach a lab at " + e.Value + ". Give the address that its machine has on the network")
		}
	}
	return Rule{Value: e.Value, Whole: SingleName(e)}, nil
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
