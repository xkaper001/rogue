package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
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
	servers []string // the host's own name servers, with a port
	slots   chan struct{}

	mu      sync.RWMutex
	allowed scope.Gateway
}

func newNameServer(servers []string) *nameServer {
	return &nameServer{servers: servers, slots: make(chan struct{}, asksAtOnce)}
}

func (s *nameServer) allow(names []scope.Name) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowed = scope.Gateway{Names: names}
}

func (s *nameServer) answer(p []byte, network string) []byte {
	q, ok := readQuestion(p)
	if !ok {
		if len(p) < dnsHeader || p[2]&0x80 != 0 {
			return nil // not a question at all
		}
		return q.no(refused)
	}
	s.mu.RLock()
	ok = s.allowed.AllowsName(q.name)
	s.mu.RUnlock()
	if !ok {
		return q.no(refused)
	}
	for _, server := range s.servers {
		if a, err := q.ask(network, server); err == nil {
			binary.BigEndian.PutUint16(a, q.id)
			return a
		}
	}
	return q.no(failed)
}

func (q question) ask(network, server string) ([]byte, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(b[:])
	ctx, cancel := context.WithTimeout(context.Background(), askTime)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, network, server)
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
			if a := s.answer(buf[:n], "udp"); a != nil {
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
			if a := s.answer(p, "tcp"); a != nil {
				_ = writeLong(c, a)
			}
		}()
	}
}

// namesSetup is the first line the process gets. After it, each line is a new
// list of names, and each gets an empty line back once it holds.
type namesSetup struct {
	Servers []string `json:"servers"`
}

// ServeNames is the name server's own process. It ends with its input.
func ServeNames(in io.Reader, out io.Writer, udp net.PacketConn, tcp net.Listener) error {
	lines := json.NewDecoder(bufio.NewReader(in))
	var setup namesSetup
	if err := lines.Decode(&setup); err != nil {
		return err
	}
	s := newNameServer(setup.Servers)
	go func() { _ = s.packets(udp) }()
	go func() { _ = s.connections(tcp) }()
	defer udp.Close()
	defer tcp.Close()
	for {
		if _, err := out.Write([]byte{'\n'}); err != nil {
			return err
		}
		var names []scope.Name
		if err := lines.Decode(&names); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		s.allow(names)
	}
}

// nameServers reads the servers a computer uses, from the text of its
// resolv.conf.
func nameServers(text string) (out []string) {
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && len(out) < 3 {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, net.JoinHostPort(a.String(), "53"))
			}
		}
	}
	return out
}
