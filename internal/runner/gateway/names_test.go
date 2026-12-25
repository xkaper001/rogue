package gateway

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// asks builds a query as a tool would.
func asks(id uint16, kind uint16, name string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for l := range strings.SplitSeq(name, ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, kind)
	return append(b, 0, 1)
}

// upstream is a made-up name server on this computer that writes down what it
// is asked.
type upstream struct {
	addr string
	mu   sync.Mutex
	got  [][]byte
}

func newUpstream(t *testing.T, at string) *upstream {
	t.Helper()
	udp, err := net.ListenPacket("udp", at)
	if err != nil {
		t.Fatal(err)
	}
	u := &upstream{addr: udp.LocalAddr().String()}
	tcp, err := net.Listen("tcp", u.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = udp.Close(), tcp.Close() })
	reply := func(p []byte) []byte {
		u.mu.Lock()
		u.got = append(u.got, bytes.Clone(p))
		u.mu.Unlock()
		a := bytes.Clone(p)
		a[2] |= 0x80
		// Another name for it, and then its addresses.
		a[7] = 3
		a = append(a[:dnsHeader+bytes.IndexByte(a[dnsHeader:], 0)+5], 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 3, 1, 'x', 0)
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 0, 0, 7)
		return append(append(a, 1, 'x', 0, 0, 28, 0, 1, 0, 0, 0, 9, 0, 16), netip.MustParseAddr("fd00::7").AsSlice()...)
	}
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			a := reply(b[:n])
			wrong := bytes.Clone(a)
			wrong[0] ^= 1 // someone else's answer comes first
			_, _ = udp.WriteTo(wrong, from)
			_, _ = udp.WriteTo(a, from)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			if p, err := readLong(c); err == nil {
				_ = writeLong(c, reply(p))
			}
			_ = c.Close()
		}
	}()
	return u
}

func (u *upstream) asked() [][]byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := u.got
	u.got = nil
	return out
}

func askAt(network, to string, p []byte) ([]byte, error) {
	c, err := net.DialTimeout(network, to, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if network == "tcp" {
		if err := writeLong(c, p); err != nil {
			return nil, err
		}
		return readLong(c)
	}
	if _, err := c.Write(p); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	n, err := c.Read(b)
	return b[:n], err
}

func TestNameServer(t *testing.T) {
	u := newUpstream(t, "127.0.0.1:0")
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in, feed := io.Pipe()
	acks, out := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- ServeNames(in, out, udp, tcp, nil) }()
	reports := json.NewDecoder(acks)
	send := func(v any) {
		t.Helper()
		if err := json.NewEncoder(feed).Encode(v); err != nil {
			t.Fatal(err)
		}
		var r report
		if err := reports.Decode(&r); err != nil || r.From.IsValid() || r.Found != nil {
			t.Fatalf("%+v, %v", r, err)
		}
	}
	servers := []string{"127.0.0.1:1", u.addr} // the first is out of order
	send(namesOrder{Servers: servers})
	ask := func(network string, p []byte) []byte {
		t.Helper()
		to := udp.LocalAddr().String()
		if network == "tcp" {
			to = tcp.Addr().String()
		}
		a, err := askAt(network, to, p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if a := ask("udp", asks(7, 1, "shop.test")); a[3]&15 != refused || len(u.asked()) != 0 {
		t.Errorf("answered before any name was allowed: %q", a)
	}
	send(namesOrder{Servers: servers, Names: []scope.Name{{Host: "shop.test"}, {Host: "acme.test", Under: true}, {Host: "old.acme.test", Block: true}}})
	for _, network := range []string{"udp", "tcp"} {
		q := asks(7, 1, "Shop.test")
		// Whatever else a tool puts in its question stays here.
		smuggle := append(bytes.Clone(q), "\x00\x00\x29secret"...)
		smuggle[11] = 1
		told := make(chan report, 1)
		go func() {
			var r report
			_ = reports.Decode(&r)
			told <- r
		}()
		a := ask(network, smuggle)
		if a[3]&15 != 0 || binary.BigEndian.Uint16(a) != 7 {
			t.Errorf("%s: %q", network, a)
		}
		want := []Found{{"shop.test", netip.MustParseAddr("10.0.0.7")}, {"shop.test", netip.MustParseAddr("fd00::7")}}
		if r := <-told; r.From.String() != "127.0.0.1" || !slices.Equal(r.Found, want) {
			t.Errorf("%s: reported %+v", network, r)
		}
		got := u.asked()
		if len(got) != 1 || bytes.Contains(got[0], []byte("secret")) || !bytes.Equal(got[0][dnsHeader:len(q)], q[dnsHeader:]) {
			t.Errorf("%s: passed on %q", network, got)
		}
		for name, p := range map[string][]byte{
			"outside":          asks(8, 1, "evil.test"),
			"excluded":         asks(8, 1, "old.acme.test"),
			"the name above":   asks(8, 1, "acme.test"),
			"a dot in a label": append(append(asks(8, 1, "")[:dnsHeader], "\x09shop.test\x00"...), 0, 1, 0, 1),
			"a whole zone":     asks(8, 252, "shop.test"),
			"another class":    append(asks(8, 1, "shop.test")[:len(q)-1], 3),
			"two questions":    append(append([]byte{0, 8, 1, 0, 0, 2}, asks(8, 1, "shop.test")[6:]...), asks(8, 1, "evil.test")[dnsHeader:]...),
			"cut off":          asks(8, 1, "shop.test")[:20],
		} {
			if a := ask(network, p); a[3]&15 != refused || binary.BigEndian.Uint16(a) != 8 {
				t.Errorf("%s, %s: %q", network, name, a)
			}
			if got := u.asked(); len(got) != 0 {
				t.Errorf("%s, %s: passed on %q", network, name, got)
			}
		}
	}
	send(namesOrder{Servers: servers})
	if a := ask("udp", asks(7, 1, "shop.test")); a[3]&15 != refused {
		t.Errorf("a name that left the scope is still answered: %q", a)
	}
	_ = feed.Close()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// Rogue checks a name before a tool may use it, so it must see every address.
func TestLooksUpForRogue(t *testing.T) {
	u := newUpstream(t, "127.0.0.1:0")
	s := &nameServer{order: namesOrder{Servers: []string{u.addr}}}
	got := s.look("DB.inside.test")
	want := []netip.Addr{netip.MustParseAddr("10.0.0.7"), netip.MustParseAddr("fd00::7")}
	for _, a := range want {
		if !slices.ContainsFunc(got.Found, func(f Found) bool { return f.Address == a }) {
			t.Errorf("%s is missing: %+v", a, got)
		}
	}
	if got.Asked != "DB.inside.test" || got.Alias != "x" || got.Problem != "" {
		t.Errorf("%+v", got)
	}
	if n := len(u.asked()); n != 2 {
		t.Errorf("asked %d times", n)
	}
	s.order.Servers = nil
	for _, name := range []string{"db.inside.test", "not a name"} {
		if got := s.look(name); got.Problem == "" || len(got.Found) > 0 {
			t.Errorf("%q: %+v", name, got)
		}
	}
	if got := nameAt([]byte{0xc0, 0}, 0); got != "" { // it points to itself
		t.Errorf("%q", got)
	}
}

func TestReadsTheHostsNameServers(t *testing.T) {
	got := nameServers("# hello\nnameserver 127.0.0.53\nsearch corp.test\nnameserver fe80::1%eth0\nnameserver bad\nnameserver 10.0.0.9\nnameserver ::1\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n", []scope.Range{rng("10.0.0.9", "10.0.0.9"), rng("::1", "::1")})
	if want := []string{"127.0.0.53:53", "[fe80::1%eth0]:53", "10.0.0.2:53"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func FuzzAnswer(f *testing.F) {
	q, _ := readQuestion(asks(1, 1, "shop.test"))
	f.Add([]byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 0, 0, 7}, byte(1))
	f.Fuzz(func(t *testing.T, rest []byte, n byte) {
		p := append(asks(1, 1, "shop.test"), rest...)
		p[7] = n
		for _, x := range q.found(p) {
			if x.Name != "shop.test" || !x.Address.IsValid() {
				t.Errorf("%+v", x)
			}
		}
	})
}

func FuzzQuestion(f *testing.F) {
	f.Add(asks(1, 1, "shop.test"))
	f.Add(asks(1, 28, "a.b.acme.test"))
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, p []byte) {
		q, ok := readQuestion(p)
		if !ok {
			return
		}
		again, ok := readQuestion(q.query(9))
		if !ok || again.name != q.name || !bytes.Equal(again.raw, q.raw) {
			t.Errorf("%q became %q", q.name, again.name)
		}
	})
}
