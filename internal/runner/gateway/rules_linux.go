package gateway

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/xkaper001/rogue/internal/scope"
)

const actPrefix = "act" // the names of all action cables start with this

// match is the start of a rule: what a packet must look like.
type match []expr.Any

func (m match) and(more ...expr.Any) match { return append(slices.Clip(m), more...) }

func (m match) name(key expr.MetaKey, op expr.CmpOp, value []byte) match {
	return m.and(&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: value})
}

func exactly(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}

// from and to match the cable a packet came in by, or leaves by.
func (m match) from(name string) match {
	return m.name(expr.MetaKeyIIFNAME, expr.CmpOpEq, exactly(name))
}
func (m match) to(name string) match { return m.name(expr.MetaKeyOIFNAME, expr.CmpOpEq, exactly(name)) }

// Comparing only the first letters matches every name that starts with them.
func (m match) fromAny(prefix string) match {
	return m.name(expr.MetaKeyIIFNAME, expr.CmpOpEq, []byte(prefix))
}
func (m match) toAny(prefix string) match {
	return m.name(expr.MetaKeyOIFNAME, expr.CmpOpEq, []byte(prefix))
}
func (m match) notFrom(prefix string) match {
	return m.name(expr.MetaKeyIIFNAME, expr.CmpOpNeq, []byte(prefix))
}
func (m match) notTo(prefix string) match {
	return m.name(expr.MetaKeyOIFNAME, expr.CmpOpNeq, []byte(prefix))
}

func (m match) family(v6 bool) match {
	f := byte(unix.NFPROTO_IPV4)
	if v6 {
		f = unix.NFPROTO_IPV6
	}
	return m.name(expr.MetaKeyNFPROTO, expr.CmpOpEq, []byte{f})
}

func (m match) protocol(p byte) match { return m.name(expr.MetaKeyL4PROTO, expr.CmpOpEq, []byte{p}) }

type side bool

const (
	source      side = false
	destination side = true
)

func (m match) load(s side, v6 bool) match {
	at, size := uint32(12), uint32(4)
	if v6 {
		at, size = 8, 16
	}
	if s == destination {
		at += size
	}
	return m.family(v6).and(&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: at, Len: size})
}

// within matches a source or destination in a range.
func (m match) within(s side, r scope.Range) match {
	m = m.load(s, r.First.Is6())
	if r.First == r.Last {
		return m.and(&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: r.First.AsSlice()})
	}
	return m.and(&expr.Cmp{Op: expr.CmpOpGte, Register: 1, Data: r.First.AsSlice()},
		&expr.Cmp{Op: expr.CmpOpLte, Register: 1, Data: r.Last.AsSlice()})
}

func (m match) not(s side, a netip.Addr) match {
	return m.load(s, a.Is6()).and(&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: a.AsSlice()})
}

func (m match) tcpPort(p uint16) match { return m.port(unix.IPPROTO_TCP, p) }

func (m match) port(protocol byte, p uint16) match {
	return m.protocol(protocol).and(
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, p)})
}

// established matches replies, and errors about what was sent.
func (m match) established() match {
	return m.state(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
}

// starting matches the first packet of a connection.
func (m match) starting() match { return m.state(expr.CtStateBitNEW) }

func (m match) state(bits uint32) match {
	return m.and(&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
			Mask: binary.NativeEndian.AppendUint32(nil, bits), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)})
}

// neighbours matches the messages IPv6 uses to find who is on a cable. They are
// never passed on, which the hop limit proves.
func (m match) neighbours() []match {
	var out []match
	for _, kind := range []byte{135, 136} { // solicitation, advertisement
		out = append(out, m.family(true).protocol(unix.IPPROTO_ICMPV6).and(
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{kind}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 7, Len: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{255}}))
	}
	return out
}

// verdict is the end of a rule. Going to another chain means the one that notes
// what it drops.
func verdict(k expr.VerdictKind) expr.Any {
	if k == expr.VerdictGoto {
		return &expr.Verdict{Kind: k, Chain: stopped}
	}
	return &expr.Verdict{Kind: k}
}

// ruleset is one table that is always replaced as a whole, in one step.
type ruleset struct {
	c     *nftables.Conn
	table *nftables.Table
}

func newRuleset(ns netns.NsHandle, name string) (*ruleset, error) {
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)), nftables.WithSockOptions(func(c *netlink.Conn) error {
		// A whole ruleset is one message, with an answer for each rule.
		return errors.Join(c.SetWriteBuffer(8<<20), c.SetReadBuffer(8<<20))
	}))
	if err != nil {
		return nil, err
	}
	r := &ruleset{c: c, table: c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: name})}
	c.FlushTable(r.table)
	return r, nil
}

func (r *ruleset) chain(name string, kind nftables.ChainType, hook *nftables.ChainHook, prio *nftables.ChainPriority, policy nftables.ChainPolicy) func(match, expr.VerdictKind) {
	c := r.c.AddChain(&nftables.Chain{Name: name, Table: r.table, Type: kind, Hooknum: hook, Priority: prio, Policy: &policy})
	return func(m match, v expr.VerdictKind) {
		r.c.AddRule(&nftables.Rule{Table: r.table, Chain: c, Exprs: m.and(verdict(v))})
	}
}

// masquerade makes a range send with the router's address.
func (r *ruleset) masquerade(from ...match) {
	c := r.c.AddChain(&nftables.Chain{Name: "nat", Table: r.table, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookPostrouting, Priority: nftables.ChainPriorityNATSource})
	for _, m := range from {
		r.c.AddRule(&nftables.Rule{Table: r.table, Chain: c, Exprs: m.and(&expr.Masq{})})
	}
}

func prefixRange(p netip.Prefix) scope.Range {
	r, _ := scope.ParseCIDR(p.Masked().String())
	return r
}

// loadRouter puts the router's rules in place. own lists the host's addresses.
//
// Every exclusion is a rule of its own. The firewall test saw excluded traffic
// get through while an address list (a set) was being replaced.
//
// With OnlyVPN, tools may leave through the tunnel's device and no other. If the
// device goes away, the route falls back to the host's network, where nothing is
// allowed out.
func loadRouter(router netns.NsHandle, allowed scope.Gateway, tunnel *Tunnel, own []netip.Addr, actions map[int]cable, most uint32) error {
	r, err := newRuleset(router, "rogue")
	if err != nil {
		return err
	}
	const drop, accept = nftables.ChainPolicyDrop, nftables.ChainPolicyAccept

	// Before anything else looks at a packet from a tool.
	first := r.chain("check", nftables.ChainTypeFilter, nftables.ChainHookPrerouting, nftables.ChainPriorityRaw, accept)
	tool := match{}.fromAny(actPrefix)
	for _, m := range tool.neighbours() {
		first(m, expr.VerdictAccept)
	}
	for n, c := range actions {
		cable := match{}.from(actionCableName(n))
		first(cable.not(source, c.far4.Addr()), expr.VerdictDrop)
		first(cable.not(source, c.far6.Addr()), expr.VerdictDrop)
	}
	// An IPv4 header longer than five words has options, such as source routing.
	first(tool.family(false).and(
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 0, Len: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x0f}, Xor: []byte{0}},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{5}}), expr.VerdictDrop)
	first(tool.family(true).and(
		&expr.Exthdr{DestRegister: 1, Type: unix.IPPROTO_ROUTING, Len: 1, Flags: unix.NFT_EXTHDR_F_PRESENT, Op: expr.ExthdrOpIpv6},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}}), expr.VerdictDrop)

	if err := r.noteStopped(); err != nil {
		return err
	}
	into := r.chain("into", nftables.ChainTypeFilter, nftables.ChainHookInput, nftables.ChainPriorityFilter, drop)
	out := r.chain("out", nftables.ChainTypeFilter, nftables.ChainHookOutput, nftables.ChainPriorityFilter, drop)
	through := r.chain("through", nftables.ChainTypeFilter, nftables.ChainHookForward, nftables.ChainPriorityFilter, drop)
	for _, m := range (match{}).neighbours() {
		into(m, expr.VerdictAccept)
		out(m, expr.VerdictAccept)
		through(m, expr.VerdictDrop) // only a forged one would be on its way elsewhere
	}

	// Tools may ask the router for names, and nothing else.
	for _, p := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
		into(tool.family(false).port(p, 53), expr.VerdictAccept)
	}
	out(match{}.toAny(actPrefix).established(), expr.VerdictAccept)

	exit := upName
	if allowed.OnlyVPN {
		exit = TunnelDevice
	}
	if tunnel != nil {
		// The router itself may talk to the VPN's server, and ask the chosen name
		// servers through the tunnel. Tools can do neither.
		for _, s := range tunnel.Servers {
			at, p := scope.Single(s.Addr.Addr()), byte(unix.IPPROTO_UDP)
			if s.TCP {
				p = unix.IPPROTO_TCP
			}
			out(match{}.to(upName).within(destination, at).port(p, s.Addr.Port()), expr.VerdictAccept)
			into(match{}.from(upName).within(source, at).established(), expr.VerdictAccept)
		}
		for _, a := range tunnel.Names {
			if slices.ContainsFunc(allowed.Block, func(b scope.Range) bool { return b.Contains(a) }) {
				continue
			}
			for _, p := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
				out(match{}.to(TunnelDevice).within(destination, scope.Single(a)).port(p, 53), expr.VerdictAccept)
			}
			into(match{}.from(TunnelDevice).within(source, scope.Single(a)).established(), expr.VerdictAccept)
		}
	}

	// Exclusions come first, also for connections that are already open.
	block := slices.Clone(allowed.Block)
	for _, a := range own {
		if !slices.Contains(allowed.Alone, a) {
			block = append(block, scope.Single(a))
		}
	}
	block = append(block, prefixRange(hostSide))
	for _, b := range block {
		through(match{}.within(destination, b), expr.VerdictGoto)
	}
	for _, b := range allowed.Block {
		through(match{}.within(source, b), expr.VerdictDrop)
	}
	through(match{}.from(exit).toAny(actPrefix).established(), expr.VerdictAccept)
	// Too many open connections would fill the host's table. The tool tries a
	// refused one again by itself.
	through(tool.to(exit).starting().and(&expr.Connlimit{Count: most, Flags: expr.NFT_CONNLIMIT_F_INV}), expr.VerdictGoto)
	for _, w := range allowed.Allow {
		m := tool.to(exit).within(destination, w.Range)
		if len(w.Ports) == 0 {
			through(m, expr.VerdictAccept)
		}
		for _, p := range w.Ports {
			through(m.tcpPort(p), expr.VerdictAccept)
		}
	}
	through(nil, expr.VerdictGoto) // everything else
	r.masquerade(match{}.to(upName), match{}.to(TunnelDevice))
	return r.c.Flush()
}
