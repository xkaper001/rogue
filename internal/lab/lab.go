// Package lab starts the practice lab: a web shop that is full of holes on
// purpose, in Docker, on the computer that runs the tools. Nothing else may ever
// reach it from a network, so every step checks what Docker really did.
package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	// Image is OWASP Juice Shop 20.5.0. The digest names its exact content, for
	// both kinds of processor.
	Image = "bkimminich/juice-shop@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09"
	// Port is where the shop listens.
	Port = "3000"
	// Name is what the lab and its network are called in Docker.
	Name = "rogue-lab"

	label = "rogue.practice-lab"
)

// Docker runs the program docker with these arguments, and returns what it
// printed. An error holds what docker said.
type Docker func(ctx context.Context, args ...string) (string, error)

// ErrNoDocker is what a Docker answers when the program is missing.
var ErrNoDocker = errors.New("docker is not installed here")

// Reasons why the lab cannot run, which a caller explains in its own way.
var (
	ErrOff      = errors.New("docker is installed, but it is not running")
	ErrNoRights = errors.New("this user may not use Docker")
	// ErrElsewhere means that the program docker controls another computer.
	ErrElsewhere = errors.New("the program docker is set up to control another computer, and the lab may run only on this one")
	// ErrHidden means that the computer cannot reach a private network of Docker.
	ErrHidden = errors.New("this kind of Docker keeps its private networks out of reach. The practice lab needs the usual Docker Engine")
)

// Lab is the practice lab on one computer.
type Lab struct {
	Docker Docker
	// Local means that only this computer's own address leads to the lab, because
	// Docker runs in a virtual machine, as on a Mac. Otherwise the lab gets a
	// private network that leads nowhere.
	Local bool
	// Wait is the time between two looks at whether the shop is open.
	Wait time.Duration

	at string // the socket of Docker
}

// State is what is there now.
type State struct {
	Image   bool   // downloaded already
	There   bool   // set up, though it may be stopped
	Running bool   // and safe
	Address string // while it runs
}

type container struct {
	State  struct{ Running bool }
	Config struct {
		Image  string
		Labels map[string]string
	}
	HostConfig struct {
		NetworkMode     string
		Privileged      bool
		PublishAllPorts bool
		Binds, CapAdd   []string
		PortBindings    map[string][]binding
	}
	NetworkSettings struct {
		Ports    map[string][]binding
		Networks map[string]struct{ IPAddress, GlobalIPv6Address string }
	}
}

type binding struct{ HostIP, HostPort string }

type network struct {
	Driver   string
	Internal bool
	Labels   map[string]string
	IPAM     struct{ Config []struct{ Subnet string } }
}

func (l *Lab) docker(ctx context.Context, args ...string) (string, error) {
	out, err := l.Docker(ctx, append([]string{"--host", l.at}, args...)...)
	return strings.TrimSpace(out), err
}

// find makes sure that Docker runs on this computer, in a way the lab can use.
func (l *Lab) find(ctx context.Context) error {
	out, err := l.Docker(ctx, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
	if err != nil {
		return err
	}
	l.at = strings.TrimSpace(out)
	if !strings.HasPrefix(l.at, "unix:///") || strings.ContainsAny(l.at, " \n") {
		return ErrElsewhere
	}
	out, err = l.docker(ctx, "info", "--format", "{{.OperatingSystem}} {{json .SecurityOptions}}")
	if err != nil {
		switch said := strings.ToLower(err.Error()); {
		case strings.Contains(said, "permission denied"):
			return ErrNoRights
		case strings.Contains(said, "connect"):
			return ErrOff
		}
		return err
	}
	if !l.Local && (strings.Contains(out, "Docker Desktop") || strings.Contains(out, "name=rootless")) {
		return ErrHidden
	}
	return nil
}

// exists looks for something called Name. A search for a name also finds longer
// ones.
func (l *Lab) exists(ctx context.Context, kind, field string) (bool, error) {
	args := []string{kind, "ls", "--filter", "name=" + Name, "--format", "{{." + field + "}}"}
	if kind == "container" {
		args = append(args, "--all")
	}
	out, err := l.docker(ctx, args...)
	return slices.Contains(strings.Fields(out), Name), err
}

func inspect[T any](ctx context.Context, l *Lab, kind string) (T, error) {
	var list []T
	out, err := l.docker(ctx, kind, "inspect", Name)
	if err == nil {
		err = json.Unmarshal([]byte(out), &list)
	}
	if err == nil && len(list) != 1 {
		err = errors.New("docker did not describe the practice lab")
	}
	if err != nil {
		var none T
		return none, err
	}
	return list[0], nil
}

var errNotOurs = fmt.Errorf("docker already has something called %s that Rogue did not make. Rogue leaves it alone: rename or remove it first", Name)

// safeNetwork says why the network could let somebody else in.
func (l *Lab) safeNetwork(n network) error {
	switch {
	case n.Labels[label] == "":
		return errNotOurs
	case n.Driver != "bridge":
		return errors.New("the network of the practice lab is not a private one")
	case !l.Local && !n.Internal:
		return errors.New("the network of the practice lab leads outside")
	}
	return nil
}

// safe says why somebody else could reach the lab, or why it could reach more
// than it should.
func (l *Lab) safe(c container) error {
	h := c.HostConfig
	switch {
	case c.Config.Labels[label] == "":
		return errNotOurs
	case c.Config.Image != Image:
		return errors.New("the practice lab runs another program than it should")
	case h.NetworkMode != Name:
		return errors.New("the practice lab is not in its own network")
	case h.Privileged || len(h.Binds)+len(h.CapAdd) > 0:
		return errors.New("the practice lab has more rights than it should")
	}
	for name := range c.NetworkSettings.Networks {
		if name != Name {
			return errors.New("the practice lab is connected to another network")
		}
	}
	open := h.PublishAllPorts
	for _, ports := range []map[string][]binding{h.PortBindings, c.NetworkSettings.Ports} {
		for _, list := range ports {
			for _, b := range list {
				open = open || !l.Local || b.HostIP != "127.0.0.1"
			}
		}
	}
	if open {
		return errors.New("other computers could reach the practice lab")
	}
	return nil
}

// address is where the tools find the lab. The computer it runs on may be
// hostile, so the address must be one that a lab can have.
func (l *Lab) address(c container, n network) (string, error) {
	if l.Local {
		for _, b := range c.NetworkSettings.Ports[Port+"/tcp"] {
			if b.HostPort == Port {
				return "127.0.0.1", nil
			}
		}
		return "", errors.New("the practice lab did not get its port")
	}
	a, err := netip.ParseAddr(c.NetworkSettings.Networks[Name].IPAddress)
	if err == nil && a.Is4() && a.IsPrivate() {
		for _, x := range n.IPAM.Config {
			if p, err := netip.ParsePrefix(x.Subnet); err == nil && p.Contains(a) {
				return a.String(), nil
			}
		}
	}
	return "", errors.New("the practice lab has no private address")
}

// look reads and checks what is there.
func (l *Lab) look(ctx context.Context) (s State, err error) {
	if s.There, err = l.exists(ctx, "container", "Names"); err != nil || !s.There {
		return s, err
	}
	c, err := inspect[container](ctx, l, "container")
	if err != nil {
		return s, err
	}
	if err := l.safe(c); err != nil {
		return s, err
	}
	n, err := inspect[network](ctx, l, "network")
	if err != nil {
		return s, err
	}
	if err := l.safeNetwork(n); err != nil || !c.State.Running {
		return s, err
	}
	s.Address, err = l.address(c, n)
	s.Running = err == nil
	return s, err
}

// Look says what is there, and changes nothing. If what is there is not safe, it
// returns an error beside it.
func (l *Lab) Look(ctx context.Context) (State, error) {
	if err := l.find(ctx); err != nil {
		return State{}, err
	}
	s, err := l.look(ctx)
	if err == nil {
		_, missing := l.docker(ctx, "image", "inspect", "--format", "{{.Id}}", Image)
		s.Image = missing == nil
	}
	return s, err
}

// Start downloads the shop if needed, starts it and waits until it is open. The
// operator must have said yes.
func (l *Lab) Start(ctx context.Context) (State, error) {
	s, err := l.Look(ctx)
	if errors.Is(err, errNotOurs) || err != nil && !s.There {
		return s, err
	}
	if err != nil { // it is Rogue's own, and somebody changed it
		if err := l.clear(ctx); err != nil {
			return s, err
		}
		s = State{}
		_, missing := l.docker(ctx, "image", "inspect", "--format", "{{.Id}}", Image)
		s.Image = missing == nil
	}
	if s.Running {
		return s, l.open(ctx)
	}
	if !s.Image {
		if _, err := l.docker(ctx, "pull", "--quiet", Image); err != nil {
			return s, fmt.Errorf("downloading the practice lab: %w", err)
		}
		s.Image = true
	}
	if !s.There {
		if err := l.create(ctx); err != nil {
			return s, errors.Join(err, l.clean(ctx))
		}
	}
	// It is checked before it runs, and again once it does.
	if _, err := l.look(ctx); err != nil {
		return s, errors.Join(err, l.clean(ctx))
	}
	if _, err := l.docker(ctx, "container", "start", Name); err != nil {
		if l.Local && (strings.Contains(err.Error(), "allocated") || strings.Contains(err.Error(), "in use")) {
			err = fmt.Errorf("another program on this computer already uses port %s. Close it, then start the lab again", Port)
		}
		return s, errors.Join(err, l.clean(ctx))
	}
	now, err := l.look(ctx)
	if err == nil && !now.Running {
		err = errors.New("the practice lab stopped at once")
	}
	if err != nil {
		return s, errors.Join(err, l.clean(ctx))
	}
	now.Image = true
	return now, l.open(ctx)
}

func (l *Lab) create(ctx context.Context) error {
	there, err := l.exists(ctx, "network", "Name")
	if err != nil {
		return err
	}
	if there {
		n, err := inspect[network](ctx, l, "network")
		if err != nil {
			return err
		}
		if err := l.safeNetwork(n); err != nil {
			return err
		}
	} else {
		args := []string{"network", "create", "--driver", "bridge", "--label", label + "=1"}
		if !l.Local {
			args = append(args, "--internal")
		}
		if _, err := l.docker(ctx, append(args, Name)...); err != nil {
			return err
		}
	}
	args := []string{"container", "create", "--name", Name, "--label", label + "=1", "--network", Name, "--restart", "no", "--pull", "never",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "1g"}
	if l.Local {
		args = append(args, "--publish", "127.0.0.1:"+Port+":"+Port)
	}
	_, err = l.docker(ctx, append(args, Image)...)
	return err
}

// asks looks from inside the lab, so that nothing has to be let in for it.
const asks = `fetch("http://127.0.0.1:` + Port + `/").then(r=>process.exit(r.ok?0:1),()=>process.exit(1))`

const patience = 60 // looks

func (l *Lab) open(ctx context.Context) error {
	for range patience {
		if _, err := l.docker(ctx, "container", "exec", Name, "/nodejs/bin/node", "-e", asks); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(l.Wait):
		}
	}
	return errors.New("the practice lab started, but it does not answer")
}

// Stop stops the lab. It can start again.
func (l *Lab) Stop(ctx context.Context) error {
	if err := l.find(ctx); err != nil {
		return err
	}
	if err := l.ours(ctx); err != nil {
		return err
	}
	_, err := l.docker(ctx, "container", "stop", Name)
	return err
}

// Remove deletes the lab and its network, and the download too if asked.
func (l *Lab) Remove(ctx context.Context, image bool) error {
	if err := l.find(ctx); err != nil {
		return err
	}
	if err := l.clear(ctx); err != nil {
		return err
	}
	if image {
		if _, err := l.docker(ctx, "image", "rm", Image); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such image") {
			return err
		}
	}
	return nil
}

// ours refuses to touch a container that Rogue did not make.
func (l *Lab) ours(ctx context.Context) error {
	c, err := inspect[container](ctx, l, "container")
	if err == nil && c.Config.Labels[label] == "" {
		err = errNotOurs
	}
	return err
}

// clean is clear after something went wrong, also when the operator gave up.
func (l *Lab) clean(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := l.clear(ctx); err != nil && !errors.Is(err, errNotOurs) {
		return err
	}
	return nil
}

func (l *Lab) clear(ctx context.Context) error {
	there, err := l.exists(ctx, "container", "Names")
	if err != nil {
		return err
	}
	if there {
		if err := l.ours(ctx); err != nil {
			return err
		}
		if _, err := l.docker(ctx, "container", "rm", "--force", "--volumes", Name); err != nil {
			return err
		}
	}
	if there, err = l.exists(ctx, "network", "Name"); err != nil || !there {
		return err
	}
	n, err := inspect[network](ctx, l, "network")
	if err != nil {
		return err
	}
	if n.Labels[label] == "" {
		return errNotOurs
	}
	_, err = l.docker(ctx, "network", "rm", Name)
	return err
}
