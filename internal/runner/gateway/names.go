package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// The name server for tools. It reads what tools send, so it runs in a process
// of its own, as a user with no rights. It only ever passes on one question
// about one allowed name, written afresh, to the host's own name servers.

const (
	dnsHeader   = 12
	maxQuestion = dnsHeader + 255 + 4
	refused     = 5
	failed      = 2
	askTime     = 5 * time.Second
	asksAtOnce  = 64
)

// question is what a tool asks.
type question struct {
	id   uint16
	name string
	raw  []byte // the name, type and class as they were sent
}

// readQuestion accepts a plain query with one question, and nothing unusual.
func readQuestion(p []byte) (q question, ok bool) {
	if len(p) < dnsHeader {
		return q, false
	}
	q.id = binary.BigEndian.Uint16(p)
	// A query (not an answer), of the ordinary kind.
	if p[2]&0xf8 != 0 || binary.BigEndian.Uint16(p[4:]) != 1 {
		return q, false
	}
	var labels []string
	at := dnsHeader
	for {
		if at >= len(p) || at > dnsHeader+254 {
			return q, false
		}
		n := int(p[at])
		at++
		if n == 0 {
			break
		}
		if n > 63 || at+n > len(p) { // over 63 would be a pointer, which a question has no use for
			return q, false
		}
		label := p[at : at+n]
		// A dot inside a label would read as another name.
		if bytes.IndexByte(label, '.') >= 0 {
			return q, false
		}
		labels = append(labels, string(label))
		at += n
	}
	if at+4 > len(p) || binary.BigEndian.Uint16(p[at+2:]) != 1 { // class: internet
		return q, false
	}
	switch binary.BigEndian.Uint16(p[at:]) {
	case 251, 252: // copies of a whole zone
		return q, false
	}
	q.name, q.raw = strings.Join(labels, "."), bytes.Clone(p[dnsHeader:at+4])
	return q, true
}

// query writes the question afresh. Nothing else a tool sent goes along.
func (q question) query(id uint16) []byte {
	b := make([]byte, dnsHeader, maxQuestion+11)
	binary.BigEndian.PutUint16(b, id)
	b[2] = 1 // please look further
	b[5], b[11] = 1, 1
	b = append(b, q.raw...)
	// Room for answers up to 1232 bytes, which fit in one packet everywhere.
	return append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
}

// no answers with an error.
func (q question) no(code byte) []byte {
	b := make([]byte, dnsHeader, maxQuestion)
	binary.BigEndian.PutUint16(b, q.id)
	b[2], b[3] = 0x81, 0x80|code
	if q.raw != nil {
		b[5] = 1
	}
	return append(b, q.raw...)
}

// answers reports whether p answers the question.
func (q question) answers(p []byte, id uint16) bool {
	return len(p) >= dnsHeader+len(q.raw) && binary.BigEndian.Uint16(p) == id && p[2]&0x80 != 0 &&
		bytes.EqualFold(p[dnsHeader:dnsHeader+len(q.raw)], q.raw)
}

// nameServer answers tools.
type nameServer struct {
	slots   chan struct{}
	through dialer // connects through the VPN

	mu    sync.RWMutex
	order namesOrder

	writing sync.Mutex
	out     *json.Encoder
}

func (s *nameServer) report(r report) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	return s.out.Encode(r)
}

func (s *nameServer) answer(p []byte, network string, from net.Addr) []byte {
	q, ok := readQuestion(p)
	if !ok {
		if len(p) < dnsHeader || p[2]&0x80 != 0 {
			return nil // not a question at all
		}
		return q.no(refused)
	}
	s.mu.RLock()
	servers, dial, ok := s.order.Servers, s.dial(), scope.Gateway{Names: s.order.Names}.AllowsName(q.name)
	s.mu.RUnlock()
	if !ok {
		return q.no(refused)
	}
	for _, server := range servers {
		a, err := q.ask(dial, network, server)
		if err != nil {
			continue
		}
		binary.BigEndian.PutUint16(a, q.id)
		if found := q.found(a); len(found) > 0 {
			// Reported before the tool gets it, so that it is known by the time
			// the tool ends.
			if at, err := netip.ParseAddrPort(from.String()); err != nil || s.report(report{From: at.Addr().Unmap(), Found: found}) != nil {
				return q.no(failed)
			}
		}
		return a
	}
	return q.no(failed)
}

// dialer connects to a name server.
type dialer func(ctx context.Context, network, server string) (net.Conn, error)

// dial is how the servers in force are reached. The caller holds s.mu.
func (s *nameServer) dial() dialer {
	if s.order.Tunnel {
		return s.through
	}
	return (&net.Dialer{}).DialContext
}

func (q question) ask(dial dialer, network, server string) ([]byte, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(b[:])
	ctx, cancel := context.WithTimeout(context.Background(), askTime)
	defer cancel()
	c, err := dial(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(askTime))
	if network == "tcp" {
		if err := writeLong(c, q.query(id)); err != nil {
			return nil, err
		}
		a, err := readLong(c)
		if err == nil && !q.answers(a, id) {
			err = errors.New("this answers something else")
		}
		return a, err
	}
	if _, err := c.Write(q.query(id)); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if q.answers(buf[:n], id) {
			return buf[:n], nil
		}
	}
}

// Over TCP, each message starts with its length.
func readLong(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeLong(w io.Writer, b []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

func (s *nameServer) packets(c net.PacketConn) error {
	for {
		buf := make([]byte, 1500)
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		s.slots <- struct{}{} // a flood waits here, and then in the kernel
		go func() {
			defer func() { <-s.slots }()
			if a := s.answer(buf[:n], "udp", from); a != nil {
				_, _ = c.WriteTo(a, from)
			}
		}()
	}
}

func (s *nameServer) connections(l net.Listener) error {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			time.Sleep(50 * time.Millisecond) // too many open connections, for example
			continue
		}
		s.slots <- struct{}{}
		go func() {
			defer func() { <-s.slots }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * askTime))
			p, err := readLong(c)
			if err != nil {
				return
			}
			if a := s.answer(p, "tcp", c.RemoteAddr()); a != nil {
				_ = writeLong(c, a)
			}
		}()
	}
}

// namesOrder is a line the process gets: what holds from now on. The answer is
// an empty report, so everything reported before it is known by then too.
type namesOrder struct {
	Servers []string     `json:"servers"` // the host's own, or the VPN's, with a port
	Tunnel  bool         `json:"tunnel"`  // they are reached through the VPN
	Names   []scope.Name `json:"names"`
	// Ask is a name that Rogue itself wants to know about. Nothing else in the
	// order counts then.
	Ask string `json:"ask,omitempty"`
}

// Found is an address that a name led to when a tool looked it up.
type Found struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
}

// report is a line the process sends.
type report struct {
	From  netip.Addr `json:"from,omitzero"` // the tool's address
	Found []Found    `json:"found,omitempty"`
	// Asked repeats the name Rogue asked for. Alias is what it points to.
	Asked   string `json:"asked,omitempty"`
	Alias   string `json:"alias,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// ServeNames is the name server's own process. It ends with its input.
func ServeNames(in io.Reader, out io.Writer, udp net.PacketConn, tcp net.Listener, through dialer) error {
	defer udp.Close()
	defer tcp.Close()
	s := &nameServer{out: json.NewEncoder(out), slots: make(chan struct{}, asksAtOnce), through: through}
	go func() { _ = s.packets(udp) }()
	go func() { _ = s.connections(tcp) }()
	for lines := json.NewDecoder(in); ; {
		var o namesOrder
		if err := lines.Decode(&o); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if o.Ask != "" {
			go func() { _ = s.report(s.look(o.Ask)) }()
			continue
		}
		s.mu.Lock()
		s.order = o
		s.mu.Unlock()
		if err := s.report(report{}); err != nil {
			return err
		}
	}
}

// look finds the addresses of a name for Rogue.
func (s *nameServer) look(name string) report {
	out := report{Asked: name}
	host, err := scope.ParseHost(name)
	if err != nil {
		out.Problem = "this is not a name"
		return out
	}
	s.mu.RLock()
	servers, dial := s.order.Servers, s.dial()
	s.mu.RUnlock()
	var kinds sync.WaitGroup
	var mu sync.Mutex
	answered := 0
	for _, kind := range []uint16{1, 28} { // A and AAAA
		kinds.Go(func() {
			q := question{name: host, raw: writeQuestion(host, kind)}
			for _, server := range servers {
				a, err := q.ask(dial, "udp", server)
				if err == nil && a[2]&2 != 0 { // it did not fit
					a, err = q.ask(dial, "tcp", server)
				}
				if err != nil || a[3]&15 != 0 && a[3]&15 != 3 {
					continue
				}
				mu.Lock()
				defer mu.Unlock()
				answered++
				found, alias := q.read(a)
				out.Found = append(out.Found, found...)
				if alias != "" {
					out.Alias = alias
				}
				return
			}
		})
	}
	kinds.Wait()
	if answered < 2 { // half an answer could hide an excluded address
		out.Problem, out.Found = "no name server answered", nil
	}
	return out
}

func writeQuestion(host string, kind uint16) (raw []byte) {
	for label := range strings.SplitSeq(host, ".") {
		raw = append(append(raw, byte(len(label))), label...)
	}
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(raw, 0), kind), 1)
}

// nameAt reads a name in a message, which may point to an earlier part of it.
func nameAt(p []byte, at int) string {
	var labels []string
	for range 128 {
		if at >= len(p) {
			return ""
		}
		n := int(p[at])
		switch {
		case n == 0:
			return strings.ToLower(strings.Join(labels, "."))
		case n >= 0xc0:
			if at+1 >= len(p) {
				return ""
			}
			at = (n&0x3f)<<8 | int(p[at+1])
		case n > 63 || at+1+n > len(p):
			return ""
		default:
			labels = append(labels, string(p[at+1:at+1+n]))
			at += 1 + n
		}
	}
	return ""
}

// found lists the addresses in an answer to q.
func (q question) found(p []byte) []Found {
	out, _ := q.read(p)
	return out
}

// read lists the addresses in an answer to q, and the last name it points to.
func (q question) read(p []byte) (out []Found, alias string) {
	at := dnsHeader + len(q.raw)
	for range binary.BigEndian.Uint16(p[6:]) {
		for { // the name, which may end in a pointer
			if at >= len(p) {
				return out, alias
			}
			n := int(p[at])
			if n >= 0xc0 {
				at += 2
				break
			}
			at += 1 + n
			if n == 0 {
				break
			}
		}
		if at+10 > len(p) {
			return out, alias
		}
		kind, size := binary.BigEndian.Uint16(p[at:]), int(binary.BigEndian.Uint16(p[at+8:]))
		at += 10
		if at+size > len(p) {
			return out, alias
		}
		if a, ok := netip.AddrFromSlice(p[at : at+size]); ok && len(out) < 50 && (kind == 1 && size == 4 || kind == 28 && size == 16) {
			out = append(out, Found{Name: strings.ToLower(strings.TrimSuffix(q.name, ".")), Address: a.Unmap()})
		}
		if kind == 5 { // it points to another name
			alias = cmp.Or(nameAt(p, at), "?")
		}
		at += size
	}
	return out, alias
}

// nameServers reads the servers a computer uses, from the text of its
// resolv.conf.
func nameServers(text string, block []scope.Range) (out []string) {
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && len(out) < 3 {
			a, err := netip.ParseAddr(f[1])
			// Rogue does not contact an excluded machine for names either.
			if err == nil && !slices.ContainsFunc(block, func(b scope.Range) bool { return b.Contains(a.WithZone("").Unmap()) }) {
				out = append(out, net.JoinHostPort(a.String(), "53"))
			}
		}
	}
	return out
}
