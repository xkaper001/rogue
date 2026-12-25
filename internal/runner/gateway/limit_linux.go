package gateway

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A tool is slowed at its own end of the cable. Its packets wait in a queue
// there, and once that holds enough of them the kernel makes the tool wait. At
// the router's end they could only be dropped.
//
// New connections, and everything that is not part of one, count against the
// limit. What follows on an open connection gets ten times as much, because
// even one web page takes many packets.

const (
	burst   = 10 // what may leave at once after a pause
	followX = 10
	queue   = 100_000 // packets, more than the kernel lets a tool have waiting
	maxRate = 3000
	// Linux limits bytes, not packets. Counting this much extra for each packet
	// makes all of them about the same size.
	padding = 60_000
)

// limit slows the tool. rate is in packets a second.
func (n *Namespace) limit(h *netlink.Handle, rate int) error {
	link, err := h.LinkByName(actionName)
	if err != nil {
		return err
	}
	index := link.Attrs().Index
	root := netlink.NewHtb(netlink.QdiscAttrs{LinkIndex: index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT})
	root.Defcls = 1
	if err := h.QdiscAdd(root); err != nil {
		return fmt.Errorf("this kernel cannot limit traffic: %w", err)
	}
	if err := inside(n.ns, func() error {
		return errors.Join(speed(index, 1, rate), speed(index, 2, rate*followX))
	}); err != nil {
		return err
	}
	// TCP, with ACK and without SYN: part of an open connection.
	const flags, ack = 0x0012_0000, 0x0010_0000
	for i, f := range []struct {
		protocol uint16
		keys     []nl.TcU32Key
	}{
		{unix.ETH_P_IP, []nl.TcU32Key{
			{Off: 0, Mask: 0x0f00_0000, Val: 0x0500_0000}, // no options, so the flags are where they should be
			{Off: 4, Mask: 0x0000_3fff, Val: 0},           // not a fragment
			{Off: 8, Mask: 0x00ff_0000, Val: 0x0006_0000},
			{Off: 32, Mask: flags, Val: ack}}},
		{unix.ETH_P_IPV6, []nl.TcU32Key{
			{Off: 4, Mask: 0x0000_ff00, Val: 0x0000_0600},
			{Off: 52, Mask: flags, Val: ack}}},
	} {
		if err := h.FilterAdd(&netlink.U32{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: index, Parent: root.Handle, Priority: uint16(i + 1), Protocol: f.protocol},
			ClassId:     netlink.MakeHandle(1, 2),
			Sel:         &nl.TcU32Sel{Flags: nl.TC_U32_TERMINAL, Nkeys: uint8(len(f.keys)), Keys: f.keys},
		}); err != nil {
			return fmt.Errorf("this kernel cannot sort traffic: %w", err)
		}
	}
	return nil
}

// speed adds a queue that lets through a number of packets a second. The
// library cannot set the padding, so this writes the message itself. It must
// run inside the namespace.
func speed(index int, id uint16, rate int) error {
	spec := nl.TcRateSpec{Linklayer: nl.LINKLAYER_ETHERNET, Overhead: padding, Rate: uint32(rate * padding)}
	// In the kernel's own unit, 64 nanoseconds.
	wait := uint32(uint64(burst) * 1_000_000_000 / uint64(rate) / 64)
	options := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
	options.AddRtAttr(nl.TCA_HTB_PARMS, (&nl.TcHtbCopt{Rate: spec, Ceil: spec, Buffer: wait, Cbuffer: wait, Quantum: 10_000}).Serialize())
	req := nl.NewNetlinkRequest(unix.RTM_NEWTCLASS, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(index), Handle: netlink.MakeHandle(1, id), Parent: netlink.MakeHandle(1, 0)})
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("htb")))
	req.AddData(options)
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		return fmt.Errorf("limiting traffic: %w", err)
	}
	// The queue where packets wait. By itself it would be as short as the
	// cable's own, and drop what does not fit.
	req = nl.NewNetlinkRequest(unix.RTM_NEWQDISC, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(index), Handle: netlink.MakeHandle(id+1, 0), Parent: netlink.MakeHandle(1, id)})
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("pfifo")))
	req.AddData(nl.NewRtAttr(nl.TCA_OPTIONS, nl.Uint32Attr(queue)))
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		return fmt.Errorf("making the queue for traffic: %w", err)
	}
	return nil
}

// mostConnections is how many connections a workspace may have open at once: a
// quarter of what the host can keep track of.
func mostConnections() uint32 {
	const low, high = 1000, 20_000
	text, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max")
	if err != nil {
		return high / 2 // the host does not track connections yet
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(text)), 10, 32)
	if err != nil {
		return low
	}
	return uint32(min(max(n/4, low), high))
}
