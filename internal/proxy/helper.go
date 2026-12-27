package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

const dialTime = 15 * time.Second

// Dial opens a connection from the tools host.
type Dial func(ctx context.Context, host string, port uint16) (net.Conn, error)

// Help is the main function of the helper on the tools host. The runner starts
// it like a tool: as a user of its own, in the sandbox, in a network that ends
// at the gateway. So this makes connections and decides nothing.
func Help(in io.Reader, out io.Writer, dial Dial) error {
	m := newMux(out)
	m.accept = func(s *stream, order []byte) error {
		host, port, err := readOrder(order)
		if err == nil {
			go m.help(s, host, port, dial)
		}
		return err
	}
	err := m.run(in)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (m *mux) help(s *stream, host string, port uint16, dial Dial) {
	defer s.Close()
	ctx, cancel := context.WithTimeout(s.ctx, dialTime)
	c, err := dial(ctx, host, port)
	cancel()
	if err != nil {
		_ = m.send(refused, s.id, []byte{reason(err)})
		return
	}
	defer c.Close()
	var to netip.AddrPort
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		to = a.AddrPort()
	}
	at, _ := to.Addr().Unmap().MarshalText()
	if m.send(opened, s.id, at) == nil {
		join(c, s)
	}
}

// FromHere makes a plain connection, with the name servers of this network.
func FromHere(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if _, err := netip.ParseAddr(host); err != nil {
		host += "." // so that nothing is added to the name
	}
	return (&net.Dialer{Resolver: &net.Resolver{PreferGo: true}}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

// reason is the place of a problem in refusals.
func reason(err error) byte {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns):
		return 1
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EACCES),
		errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return 2
	case errors.Is(err, syscall.ECONNREFUSED):
		return 3
	}
	return 0
}

// join passes bytes on in both directions until both have ended, or one broke.
func join(c net.Conn, s *stream) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(c, s); err != nil {
			_ = c.Close()
		} else if half, ok := c.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}()
	if _, err := io.Copy(s, c); err != nil || s.end() != nil {
		s.Close()
	}
	<-done
	_ = c.Close()
	s.Close()
}
