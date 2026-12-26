// Package labtest is a made-up Docker for tests. It starts nothing.
package labtest

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/xkaper001/rogue/internal/lab"
)

// Docker remembers what a real one would.
type Docker struct {
	mu    sync.Mutex
	Calls []string

	Err     error  // what every command answers
	Context string // where the program docker leads
	Info    string
	Image   bool
	Busy    bool                      // the port is taken
	Closed  bool                      // the shop never opens
	Bend    func(container, net M)    // changes what Docker made
	Before  func(args []string) error // runs before each command

	container, network M
	running            bool
}

// M is a part of what Docker describes.
type M = map[string]any

// New is a Docker with nothing in it.
func New() *Docker {
	return &Docker{Context: "unix:///var/run/docker.sock", Info: `Debian GNU/Linux 13 ["name=seccomp,profile=builtin"]`}
}

// Did reports whether a command that starts like this was given.
func (d *Docker) Did(start string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.ContainsFunc(d.Calls, func(c string) bool { return strings.HasPrefix(c, start) })
}

// Has says what is there.
func (d *Docker) Has() (container, network, running bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.container != nil, d.network != nil, d.running
}

// Put adds a container and a network that somebody else made.
func (d *Docker) Put() {
	d.container = M{"Config": M{"Image": "postgres", "Labels": M{}}}
	d.network = M{"Driver": "bridge", "Labels": M{}}
}

func after(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 {
		return args[i+1]
	}
	return ""
}

func labels(args []string) M {
	name, value, _ := strings.Cut(after(args, "--label"), "=")
	return M{name: value}
}

// Run implements lab.Docker.
func (d *Docker) Run(ctx context.Context, args ...string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Before != nil {
		if err := d.Before(args); err != nil {
			return "", err
		}
	}
	if err := errors.Join(ctx.Err(), d.Err); err != nil {
		return "", err
	}
	if args[0] == "context" {
		return d.Context + "\n", nil
	}
	if args[0] != "--host" || args[1] != d.Context {
		return "", errors.New("nobody said which Docker")
	}
	args = args[2:]
	d.Calls = append(d.Calls, strings.Join(args, " "))
	show := func(m M) (string, error) {
		if m == nil {
			return "", errors.New("no such object")
		}
		text, err := json.Marshal([]M{m})
		return string(text), err
	}
	list := func(m M) (string, error) {
		if m == nil {
			return "rogue-lab-of-somebody-else\n", nil
		}
		return "rogue-lab-of-somebody-else\n" + lab.Name + "\n", nil
	}
	switch strings.Join(args[:min(2, len(args))], " ") {
	case "info --format":
		return d.Info, nil
	case "image inspect":
		if !d.Image {
			return "", errors.New("no such image")
		}
		return "sha256:1\n", nil
	case "image rm":
		d.Image = false
		return "", nil
	case "pull --quiet":
		d.Image = true
		return "", nil
	case "container ls":
		return list(d.container)
	case "network ls":
		return list(d.network)
	case "network inspect":
		return show(d.network)
	case "network create":
		d.network = M{"Driver": after(args, "--driver"), "Internal": slices.Contains(args, "--internal"), "Labels": labels(args),
			"IPAM": M{"Config": []M{{"Subnet": "172.18.0.0/16"}}}}
	case "network rm":
		d.network = nil
	case "container create":
		h := M{"NetworkMode": after(args, "--network")}
		if p := after(args, "--publish"); p != "" {
			f := strings.Split(p, ":")
			h["PortBindings"] = M{"3000/tcp": []M{{"HostIp": f[0], "HostPort": f[1]}}}
		}
		d.container = M{"Config": M{"Image": args[len(args)-1], "Labels": labels(args)}, "HostConfig": h,
			"NetworkSettings": M{"Ports": M{}, "Networks": M{after(args, "--network"): M{}}}}
	case "container start":
		if d.Busy {
			return "", errors.New("driver failed programming external connectivity: Bind for 127.0.0.1:3000 failed: port is already allocated")
		}
		d.running = true
		ports, _ := d.container["HostConfig"].(M)["PortBindings"].(M)
		d.container["State"] = M{"Running": true}
		d.container["NetworkSettings"] = M{"Ports": ports, "Networks": M{lab.Name: M{"IPAddress": "172.18.0.2"}}}
	case "container stop":
		d.running = false
		d.container["State"] = M{"Running": false}
	case "container rm":
		d.container, d.running = nil, false
	case "container exec":
		if d.Closed {
			return "", errors.New("exit status 1")
		}
	case "container inspect":
		return show(d.container)
	default:
		return "", errors.New("unknown command: " + strings.Join(args, " "))
	}
	if d.Bend != nil && d.container != nil {
		d.Bend(d.container, d.network)
	}
	return "", nil
}
