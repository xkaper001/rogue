package gateway

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// closedHost sets up a host as Docker and other firewalls do: nothing may pass.
func closedHost(l *lab) {
	l.t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(int(l.host)))
	must(l.t, err)
	drop := nftables.ChainPolicyDrop
	for _, f := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6, nftables.TableFamilyINet} {
		table := c.AddTable(&nftables.Table{Family: f, Name: "filter"})
		chain := c.AddChain(&nftables.Chain{Name: "FORWARD", Table: table, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &drop})
		c.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: match{}.from("docker0").and(verdict(expr.VerdictAccept))})
	}
	must(l.t, c.Flush())
}

// passes counts the rules in other programs' chains, and Rogue's among them.
func passes(l *lab) (all, ours int) {
	l.t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(int(l.host)))
	must(l.t, err)
	chains, err := forwarding(c)
	must(l.t, err)
	for _, x := range chains {
		rules, err := c.GetRules(x.Table, x)
		must(l.t, err)
		for _, r := range rules {
			all++
			if _, name := passFor(r); name != "" {
				ours++
			}
		}
	}
	return all, ours
}

func TestRootHostThatPassesNothingOn(t *testing.T) {
	l := newLab(t)
	if l.g.Note() != "" {
		t.Error("an open host gets a note")
	}
	closedHost(l)
	if l.g.Note() == "" {
		t.Error("nobody is told about the added rules")
	}
	for _, v6 := range l.v6 {
		if got := l.reaches(l.ok.addrs[v6], 80); got != "" {
			t.Errorf("%s: the closed host passes traffic on, so this proves nothing", family(v6))
		}
	}
	works := func(when string) {
		t.Helper()
		for _, v6 := range l.v6 {
			if got := l.reaches(l.ok.addrs[v6], 80); got != "ok" {
				t.Errorf("%s, %s: the allowed machine does not answer: %q", when, family(v6), got)
			}
			if got := l.reaches(l.bad.addrs[v6], 80); got != "" {
				t.Errorf("%s, %s: the excluded machine answers", when, family(v6))
			}
		}
		if n := len(l.bad.packets()); n > 0 {
			t.Errorf("%s: %d packets reached the excluded machine", when, n)
		}
	}
	must(t, l.g.Allow(labScope()))
	works("with Rogue's rules")
	must(t, l.g.Allow(labScope()))
	if all, ours := passes(l); all != 9 || ours != 6 {
		t.Errorf("%d rules, %d of them Rogue's", all, ours)
	}

	// Another program starts over, and Rogue's rules are gone.
	c, err := nftables.New(nftables.WithNetNSFd(int(l.host)))
	must(t, err)
	c.FlushRuleset()
	must(t, c.Flush())
	closedHost(l)
	for range 100 {
		if _, ours := passes(l); ours == 6 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	works("after a wipe")

	must(t, l.g.Close())
	if all, ours := passes(l); all != 3 || ours != 0 {
		t.Errorf("after closing: %d rules, %d of them Rogue's", all, ours)
	}
}

// The programs that manage such rules must still understand them, or Docker
// would stop working.
func TestRootIPTables(t *testing.T) {
	for _, tool := range []string{"iptables-nft", "iptables-legacy"} {
		t.Run(tool, func(t *testing.T) {
			if _, err := exec.LookPath(tool); err != nil {
				t.Skip("not installed")
			}
			l := newLab(t)
			run := func(args ...string) string {
				t.Helper()
				var out []byte
				must(t, inside(l.host, func() (err error) {
					out, err = exec.Command(tool, args...).CombinedOutput()
					if err != nil {
						t.Errorf("%s %q: %s", tool, args, out)
					}
					return err
				}))
				return string(out)
			}
			run("-P", "FORWARD", "DROP")
			run("-A", "FORWARD", "-i", "docker0", "-j", "ACCEPT")
			if got := l.reaches(l.ok.addrs[false], 80); got != "" {
				t.Error("the closed host passes traffic on, so this proves nothing")
			}
			must(t, l.g.Allow(labScope()))
			if got := l.reaches(l.ok.addrs[false], 80); got != "ok" {
				t.Errorf("the allowed machine does not answer: %q", got)
			}
			list := run("-S", "FORWARD")
			for _, want := range []string{"-A FORWARD -i " + l.g.upHost + " -j ACCEPT", "-A FORWARD -o " + l.g.upHost + " -j ACCEPT"} {
				if strings.Count(list, want) != 1 {
					t.Errorf("no single %q in\n%s", want, list)
				}
			}
			must(t, l.g.Close())
			got := strings.Fields(run("-S", "FORWARD"))
			if want := strings.Fields("-P FORWARD DROP -A FORWARD -i docker0 -j ACCEPT"); !slices.Equal(got, want) {
				t.Errorf("after closing: %q", got)
			}
		})
	}
}
