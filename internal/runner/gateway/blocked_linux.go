package gateway

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// The router notes what it stops: which tool, the address, the protocol and the
// port. The note is only a record. The packet is dropped by a rule after it,
// also when the list is full.

const (
	stopped    = "stopped"
	maxStopped = 100_000
	// maxBlocked is how many different things one action can have stopped before
	// Rogue only says that there were more.
	maxBlocked = 2000
)

func stoppedSet(t *nftables.Table, v6 bool) *nftables.Set {
	name, addr := "stopped4", nftables.TypeIPAddr
	if v6 {
		name, addr = "stopped6", nftables.TypeIP6Addr
	}
	return &nftables.Set{Table: t, Name: name, Dynamic: true, Concatenation: true, Size: maxStopped,
		KeyType: nftables.MustConcatSetType(nftables.TypeIFName, addr, nftables.TypeInetProto, nftables.TypeInetService)}
}

// noteStopped adds the chain that notes and drops. The list outlives the rules,
// which are replaced on every change.
func (r *ruleset) noteStopped() error {
	c := r.c.AddChain(&nftables.Chain{Name: stopped, Table: r.table})
	add := func(m match, last ...expr.Any) {
		r.c.AddRule(&nftables.Rule{Table: r.table, Chain: c, Exprs: m.and(last...)})
	}
	tool := match{}.fromAny(actPrefix)
	for _, v6 := range []bool{false, true} {
		set := stoppedSet(r.table, v6)
		if err := r.c.AddSet(set, nil); err != nil {
			return err
		}
		// The parts of the key lie next to each other, in registers of four bytes.
		at, size, next := uint32(16), uint32(4), uint32(13)
		if v6 {
			at, size, next = 24, 16, 16
		}
		key := func(m match, port expr.Any) match {
			return m.and(&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 8},
				&expr.Payload{DestRegister: 12, Base: expr.PayloadBaseNetworkHeader, Offset: at, Len: size},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: next}, port,
				&expr.Dynset{SrcRegKey: 8, SetName: set.Name, SetID: set.ID, Operation: uint32(unix.NFT_DYNSET_OP_ADD)})
		}
		for _, p := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			add(key(tool.family(v6).protocol(p), &expr.Payload{DestRegister: next + 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}), verdict(expr.VerdictDrop))
		}
		add(key(tool.family(v6), &expr.Immediate{Register: next + 1, Data: make([]byte, 4)}), verdict(expr.VerdictDrop))
	}
	add(nil, verdict(expr.VerdictDrop))
	return nil
}

// Blocked lists what the router stopped so far. more means that there was more
// than it could note.
func (n *Namespace) Blocked() (list []Blocked, more bool, err error) {
	g := n.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, false, errClosed
	}
	c, err := nftables.New(nftables.WithNetNSFd(int(g.router)))
	if err != nil {
		return nil, false, err
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "rogue"}
	type port struct {
		to       netip.Addr
		protocol byte
		number   uint16
	}
	var ports []port
	for _, size := range []int{4, 16} {
		set := stoppedSet(table, size == 16)
		all, err := c.GetSetElements(set)
		if err != nil {
			return nil, false, err
		}
		more = more || len(all) >= maxStopped
		var mine []nftables.SetElement
		for _, e := range all {
			if len(e.Key) != 16+size+8 || string(bytes.TrimRight(e.Key[:16], "\x00")) != actionCableName(n.number) {
				continue
			}
			mine = append(mine, nftables.SetElement{Key: e.Key})
			to, _ := netip.AddrFromSlice(e.Key[16 : 16+size])
			ports = append(ports, port{to, e.Key[16+size], binary.BigEndian.Uint16(e.Key[20+size:])})
		}
		// Room for the next tool.
		for part := range slices.Chunk(mine, 1000) {
			if err := c.SetDeleteElements(set, part); err != nil {
				return nil, false, err
			}
			if err := c.Flush(); err != nil {
				return nil, false, err
			}
		}
	}
	slices.SortFunc(ports, func(a, b port) int {
		return cmp.Or(a.to.Compare(b.to), cmp.Compare(a.protocol, b.protocol), cmp.Compare(a.number, b.number))
	})
	for _, p := range ports {
		name := protocolName(p.protocol)
		if i := len(list) - 1; i >= 0 && list[i].Address == p.to && list[i].Protocol == name && p.number > 0 && list[i].Last == p.number-1 && list[i].First > 0 {
			list[i].Last = p.number
			continue
		}
		if len(list) == maxBlocked {
			return list, true, nil
		}
		list = append(list, Blocked{p.to, name, p.number, p.number})
	}
	return list, more, nil
}

func protocolName(p byte) string {
	switch p {
	case unix.IPPROTO_TCP:
		return "tcp"
	case unix.IPPROTO_UDP:
		return "udp"
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		return "icmp"
	}
	return "protocol " + strconv.Itoa(int(p))
}
