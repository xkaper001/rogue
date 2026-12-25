package gateway

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// Some hosts refuse to pass traffic on, for example when Docker is installed.
// One firewall table cannot overrule another, so Rogue adds two rules to each
// chain that could refuse: let the router's own cable through, in and out. What
// may use that cable is still decided by Rogue's own tables.

// forwarding lists the chains of other programs that decide about passing
// traffic on.
func forwarding(c *nftables.Conn) ([]*nftables.Chain, error) {
	all, err := c.ListChains()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(x *nftables.Chain) bool {
		family := x.Table.Family
		return x.Type != nftables.ChainTypeFilter || x.Hooknum == nil || *x.Hooknum != *nftables.ChainHookForward ||
			family != nftables.TableFamilyIPv4 && family != nftables.TableFamilyIPv6 && family != nftables.TableFamilyINet ||
			strings.HasPrefix(x.Table.Name, hostPrefix)
	}), nil
}

func refuses(x *nftables.Chain) bool {
	return x.Policy != nil && *x.Policy == nftables.ChainPolicyDrop
}

// passFor returns the cable a rule lets through, if it is one of Rogue's.
func passFor(r *nftables.Rule) (key expr.MetaKey, name string) {
	for i, e := range r.Exprs {
		m, ok := e.(*expr.Meta)
		if !ok || i+1 == len(r.Exprs) || m.Key != expr.MetaKeyIIFNAME && m.Key != expr.MetaKeyOIFNAME {
			continue
		}
		if c, ok := r.Exprs[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && bytes.HasPrefix(c.Data, []byte(hostPrefix)) {
			return m.Key, string(bytes.TrimRight(c.Data, "\x00"))
		}
	}
	return 0, ""
}

// missing says which of the two rules for name a chain does not have.
func missing(c *nftables.Conn, x *nftables.Chain, name string) (in, out bool, err error) {
	rules, err := c.GetRules(x.Table, x)
	if err != nil {
		return false, false, err
	}
	if len(rules) == 0 && !refuses(x) {
		return false, false, nil
	}
	in, out = true, true
	for _, r := range rules {
		if key, n := passFor(r); n == name {
			in, out = in && key != expr.MetaKeyIIFNAME, out && key != expr.MetaKeyOIFNAME
		}
	}
	return in, out, nil
}

// letThrough adds what is missing. It must run in the host's network.
func (l hostLink) letThrough(name string) error {
	c, err := nftables.New(nftables.WithNetNSFd(int(l.ns)))
	if err != nil {
		return err
	}
	chains, err := forwarding(c)
	if err != nil {
		return err
	}
	for _, x := range chains {
		in, out, err := missing(c, x, name)
		if err != nil {
			return err
		}
		add := func(m match) {
			c.InsertRule(&nftables.Rule{Table: x.Table, Chain: x, Exprs: m.and(&expr.Counter{}, verdict(expr.VerdictAccept))})
		}
		if in {
			add(match{}.from(name))
		}
		if out {
			add(match{}.to(name))
		}
	}
	if err := c.Flush(); err != nil {
		return err
	}
	for _, tool := range oldFirewalls() {
		for _, side := range []string{"-i", "-o"} {
			rule := []string{side, name, "-j", "ACCEPT"}
			if exec.Command(tool, slices.Concat([]string{"-w", "5", "-C", "FORWARD"}, rule)...).Run() == nil {
				continue
			}
			if out, err := exec.Command(tool, slices.Concat([]string{"-w", "5", "-I", "FORWARD", "1"}, rule)...).CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %w: %s", tool, err, bytes.TrimSpace(out))
			}
		}
	}
	return nil
}

// oldFirewalls lists the programs for the kernel's older firewall, if this
// network uses it. nftables cannot see its rules.
func oldFirewalls() (tools []string) {
	for list, tool := range map[string]string{"ip_tables_names": "iptables", "ip6_tables_names": "ip6tables"} {
		text, err := os.ReadFile("/proc/thread-self/net/" + list)
		if err != nil || !slices.Contains(strings.Fields(string(text)), "filter") {
			continue
		}
		for _, name := range []string{tool + "-legacy", tool} {
			for _, dir := range []string{"/usr/sbin/", "/sbin/"} {
				if _, err := os.Stat(dir + name); err == nil {
					tools = append(tools, dir+name)
					break
				}
			}
			if len(tools) > 0 && strings.HasSuffix(tools[len(tools)-1], "/"+name) {
				break
			}
		}
	}
	return tools
}

// clearThrough removes the rules of gateways that are gone. It must run in the
// host's network.
func (l hostLink) clearThrough(c *nftables.Conn, live map[string]bool) error {
	chains, err := forwarding(c)
	if err != nil {
		return err
	}
	for _, x := range chains {
		rules, err := c.GetRules(x.Table, x)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if _, name := passFor(r); name != "" && !live[name] {
				if err := c.DelRule(r); err != nil {
					return err
				}
			}
		}
	}
	var errs []error
	for _, tool := range oldFirewalls() {
		text, err := exec.Command(tool, "-w", "5", "-S", "FORWARD").Output()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", tool, err))
			continue
		}
		for line := range strings.Lines(string(text)) {
			f := strings.Fields(line) // -A FORWARD -i rogue-1234abcd -j ACCEPT
			if len(f) == 6 && f[0] == "-A" && strings.HasPrefix(f[3], hostPrefix) && !live[f[3]] {
				f[0] = "-D"
				errs = append(errs, exec.Command(tool, append([]string{"-w", "5"}, f...)...).Run())
			}
		}
	}
	return errors.Join(errs...)
}

// whole reports whether everything the host needs for a cable is still there.
// It must run in the host's network.
func (l hostLink) whole(name string, v6 bool) (bool, error) {
	c, err := nftables.New(nftables.WithNetNSFd(int(l.ns)))
	if err != nil {
		return false, err
	}
	chains, err := c.ListChains()
	if err != nil {
		return false, err
	}
	for _, chain := range []string{"into", "through", "nat"} {
		i := slices.IndexFunc(chains, func(x *nftables.Chain) bool { return x.Table.Name == name && x.Name == chain })
		if i < 0 {
			return false, nil
		}
		if rules, err := c.GetRules(chains[i].Table, chains[i]); err != nil || len(rules) == 0 {
			return false, err
		}
	}
	others, err := forwarding(c)
	if err != nil {
		return false, err
	}
	for _, x := range others {
		if in, out, err := missing(c, x, name); err != nil || in || out {
			return false, err
		}
	}
	for _, tool := range oldFirewalls() {
		for _, side := range []string{"-i", "-o"} {
			if exec.Command(tool, "-w", "5", "-C", "FORWARD", side, name, "-j", "ACCEPT").Run() != nil {
				return false, nil
			}
		}
	}
	on, err := isOn("ipv4/ip_forward")
	if err == nil && on && v6 {
		on, err = isOn("ipv6/conf/all/forwarding")
	}
	return on, err
}

// checkEvery is how often the gateway looks whether another program changed the
// host's rules. Until they are back, traffic stops: the router's own rules are
// out of reach.
const checkEvery = 2 * time.Second

// keep puts the host's rules back whenever another program wipes them.
func (g *Gateway) keep() {
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		select {
		case <-g.stopWait:
			return
		case <-g.lost:
			return
		case <-tick.C:
		}
		g.mu.Lock()
		if g.allows && !g.closed {
			ok := false
			err := inside(g.host.ns, func() (err error) {
				ok, err = g.host.whole(g.upHost, g.needsV6())
				return err
			})
			if err == nil && !ok {
				_ = g.openHost() // if this fails, the next round tries again
			}
		}
		g.mu.Unlock()
	}
}

// needsV6 reports whether the host has to pass on IPv6.
func (g *Gateway) needsV6() bool {
	return g.v6 && (needsV6(g.allowed) || g.tunnel != nil && slices.ContainsFunc(g.tunnel.Servers, func(s Server) bool { return s.Addr.Addr().Is6() }))
}

func (g *Gateway) openHost() error {
	return g.host.open(g.upHost, g.up, g.allowed.Alone, g.needsV6())
}

// Note says what Rogue has to change on this host, or nothing.
func (g *Gateway) Note() string {
	c, err := nftables.New(nftables.WithNetNSFd(int(g.host.ns)))
	if err != nil {
		return ""
	}
	chains, err := forwarding(c)
	if err != nil || !slices.ContainsFunc(chains, refuses) {
		return ""
	}
	return "this computer's firewall does not pass traffic on, which is usual with Docker. While Rogue runs, it adds a rule there for its own traffic only, and removes it at the end"
}
