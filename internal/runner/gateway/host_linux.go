package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/xkaper001/rogue/internal/scope"
)

// stateDir holds what the host's settings were, so that the last gateway to
// close can put them back. It is cleared when the computer restarts, and so are
// the settings.
const stateDir = "/run/rogue"

// before is how the host was set up before any gateway changed it.
type before struct {
	Forward4 bool     `json:"forward4"`            // Rogue turned it on
	Forward6 bool     `json:"forward6"`            // Rogue turned it on
	AcceptRA []string `json:"accept_ra,omitempty"` // interfaces that kept their automatic address
}

// hostLink is the gateway's side of the host's own network.
type hostLink struct {
	ns    netns.NsHandle
	h     *netlink.Handle
	state string // folder
}

// locked runs f while no other runner changes the host, and saves what f
// changes in b.
func (l hostLink) locked(f func(b *before) error) error {
	if err := os.MkdirAll(l.state, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(l.state, "lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	var b before
	path := filepath.Join(l.state, "before.json")
	if text, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(text, &b); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	work := f(&b)
	text, err := json.Marshal(b)
	if err == nil {
		err = os.WriteFile(path+".new", text, 0o600)
	}
	if err == nil {
		err = os.Rename(path+".new", path)
	}
	return errors.Join(work, err)
}

func option(name string) string { return "/proc/sys/net/" + name }

func isOn(name string) (bool, error) {
	v, err := os.ReadFile(option(name))
	return strings.TrimSpace(string(v)) != "0", err
}

func set(name, value string) error { return os.WriteFile(option(name), []byte(value), 0) }

// open lets the host pass on what the router sends, and nothing else: turning
// this on must not make the host a router for other machines.
func (l hostLink) open(name string, up cable, alone []netip.Addr, v6 bool) error {
	return l.locked(func(b *before) error {
		return inside(l.ns, func() error {
			on4, err := isOn("ipv4/ip_forward")
			if err != nil {
				return err
			}
			on6 := true
			if v6 {
				if on6, err = isOn("ipv6/conf/all/forwarding"); err != nil {
					return err
				}
			}
			// What Rogue turned on earlier stays marked as Rogue's.
			b.Forward4 = b.Forward4 || !on4
			b.Forward6 = b.Forward6 || !on6
			// Rules first, so that there is no moment when it forwards for others.
			if err := loadHost(l.ns, name, up, alone, *b); err != nil {
				return err
			}
			if err := l.letThrough(name); err != nil {
				return fmt.Errorf("the host's own firewall: %w", err)
			}
			if !on4 {
				if err := set("ipv4/ip_forward", "1"); err != nil {
					return err
				}
			}
			if on6 {
				return nil
			}
			// A host that forwards IPv6 stops listening for its own router,
			// and would lose its IPv6 connection. The value 2 keeps it.
			links, err := l.h.LinkList()
			if err != nil {
				return err
			}
			for _, link := range links {
				o := "ipv6/conf/" + link.Attrs().Name + "/accept_ra"
				if v, err := os.ReadFile(option(o)); err == nil && strings.TrimSpace(string(v)) == "1" {
					if err := set(o, "2"); err != nil {
						return err
					}
					b.AcceptRA = append(b.AcceptRA, link.Attrs().Name)
				}
			}
			return set("ipv6/conf/all/forwarding", "1")
		})
	})
}

// tidy removes the rules of gateways that are gone. After the last one, it puts
// the host's settings back.
func (l hostLink) tidy() error {
	return l.locked(func(b *before) error {
		links, err := l.h.LinkList()
		if err != nil {
			return err
		}
		live := map[string]bool{}
		for _, link := range links {
			if name := link.Attrs().Name; strings.HasPrefix(name, hostPrefix) {
				live[name] = true
			}
		}
		if len(live) == 0 {
			// Settings before rules: the host must not forward for others in between.
			if err := inside(l.ns, func() error { return putBack(b) }); err != nil {
				return err
			}
		}
		c, err := nftables.New(nftables.WithNetNSFd(int(l.ns)))
		if err != nil {
			return err
		}
		if err := inside(l.ns, func() error { return l.clearThrough(c, live) }); err != nil {
			return err
		}
		tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
		if err != nil {
			return err
		}
		for _, t := range tables {
			if strings.HasPrefix(t.Name, hostPrefix) && !live[t.Name] {
				c.DelTable(t)
			}
		}
		return c.Flush()
	})
}

func putBack(b *before) error {
	if b.Forward4 {
		if err := set("ipv4/ip_forward", "0"); err != nil {
			return err
		}
		b.Forward4 = false
	}
	if b.Forward6 {
		if err := set("ipv6/conf/all/forwarding", "0"); err != nil {
			return err
		}
		b.Forward6 = false
	}
	for _, name := range b.AcceptRA {
		if err := set("ipv6/conf/"+name+"/accept_ra", "1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	b.AcceptRA = nil
	return nil
}

// loadHost writes the host's rules for one gateway, in a table of its own.
func loadHost(host netns.NsHandle, name string, up cable, alone []netip.Addr, b before) error {
	r, err := newRuleset(host, name)
	if err != nil {
		return err
	}
	const accept = nftables.ChainPolicyAccept
	// The router blocks the host's own services already. This holds even for an
	// address the host was given a moment ago.
	into := r.chain("into", nftables.ChainTypeFilter, nftables.ChainHookInput, nftables.ChainPriorityFilter, accept)
	cable := match{}.from(name)
	for _, m := range cable.neighbours() {
		into(m, expr.VerdictAccept)
	}
	for _, a := range alone {
		into(cable.within(destination, scope.Single(a)), expr.VerdictAccept)
	}
	into(cable, expr.VerdictDrop)

	through := r.chain("through", nftables.ChainTypeFilter, nftables.ChainHookForward, nftables.ChainPriorityFilter, accept)
	// Only replies may come back, and one workspace never reaches another.
	through(match{}.to(name).established(), expr.VerdictAccept)
	through(match{}.to(name), expr.VerdictDrop)
	for v6, on := range map[bool]bool{false: b.Forward4, true: b.Forward6} {
		if on {
			through(match{}.family(v6).notFrom(hostPrefix).notTo(hostPrefix), expr.VerdictDrop)
		}
	}
	r.masquerade(match{}.within(source, scope.Single(up.far4.Addr())))
	r.c.AddRule(&nftables.Rule{Table: r.table, Chain: &nftables.Chain{Name: "nat", Table: r.table},
		Exprs: match{}.within(source, scope.Single(up.far6.Addr())).and(&expr.Masq{})})
	return r.c.Flush()
}
