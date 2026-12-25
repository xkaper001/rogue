package gateway

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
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

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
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
		return append(a, "answer"...)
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

func TestNameServer(t *testing.T) {
	u := newUpstream(t)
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
	go func() { done <- ServeNames(in, out, udp, tcp) }()
	send := func(v any) {
		t.Helper()
		if err := json.NewEncoder(feed).Encode(v); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(acks, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	send(namesSetup{Servers: []string{u.addr}})
	ask := func(network string, p []byte) []byte {
		t.Helper()
		to := udp.LocalAddr().String()
		if network == "tcp" {
			to = tcp.Addr().String()
		}
		c, err := net.Dial(network, to)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if network == "tcp" {
			if err := writeLong(c, p); err != nil {
				t.Fatal(err)
			}
			a, err := readLong(c)
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	if a := ask("udp", asks(7, 1, "shop.test")); a[3]&15 != refused || len(u.asked()) != 0 {
		t.Errorf("answered before any name was allowed: %q", a)
	}
	send([]scope.Name{{Host: "shop.test"}, {Host: "acme.test", Under: true}, {Host: "old.acme.test", Block: true}})
	for _, network := range []string{"udp", "tcp"} {
		q := asks(7, 1, "Shop.test")
		// Whatever else a tool puts in its question stays here.
		smuggle := append(bytes.Clone(q), "\x00\x00\x29secret"...)
		smuggle[11] = 1
		a := ask(network, smuggle)
		if a[3]&15 != 0 || binary.BigEndian.Uint16(a) != 7 || !bytes.HasSuffix(a, []byte("answer")) {
			t.Errorf("%s: %q", network, a)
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
	send([]scope.Name{})
	if a := ask("udp", asks(7, 1, "shop.test")); a[3]&15 != refused {
		t.Errorf("a name that left the scope is still answered: %q", a)
	}
	_ = feed.Close()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestReadsTheHostsNameServers(t *testing.T) {
	got := nameServers("# hello\nnameserver 127.0.0.53\nsearch corp.test\nnameserver fe80::1%eth0\nnameserver bad\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n")
	if want := []string{"127.0.0.53:53", "[fe80::1%eth0]:53", "10.0.0.2:53"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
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
