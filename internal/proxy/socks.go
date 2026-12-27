package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// The part of SOCKS5 (RFC 1928, and RFC 1929 for the login) that Rogue speaks:
// connections only, and never without the login.

var greetTime = 10 * time.Second // for a program to say what it wants

const (
	version   = 5
	withLogin = 2
	noMethod  = 0xff
	connect   = 1

	itWorked     = 0
	itFailed     = 1
	notAllowed   = 2
	noRoute      = 4
	noAnswer     = 5
	noCommand    = 7
	noAddressing = 8
)

var errOddAddress = errors.New("this is not an address or a name that Rogue can check")

// serve answers one program.
func (p *Proxy) serve(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(greetTime))
	if !p.greet(c) {
		return
	}
	to, code, err := readRequest(c)
	if err != nil {
		if code != 0 {
			answer(c, code)
		}
		return
	}
	_ = c.SetDeadline(time.Time{})
	p.saw(to)
	s, to, code, err := p.pass(c, to)
	p.opts.Report(Report{To: to, Problem: err, Refused: code == notAllowed})
	if err != nil {
		answer(c, code)
		return
	}
	defer p.forget(s)
	if answer(c, itWorked) == nil {
		join(&seenConn{Conn: c, saw: func() { p.saw(to) }}, s.stream)
	}
}

// greet agrees on the login and checks it.
func (p *Proxy) greet(c net.Conn) bool {
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != version {
		return false
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}
	method := byte(noMethod)
	for _, m := range methods {
		if m == withLogin {
			method = withLogin
		}
	}
	if _, err := c.Write([]byte{version, method}); err != nil || method == noMethod {
		return false
	}
	if _, err := io.ReadFull(c, head[:1]); err != nil || head[0] != 1 {
		return false
	}
	user, err := readShort(c)
	if err != nil {
		return false
	}
	word, err := readShort(c)
	if err != nil {
		return false
	}
	// Both are always compared, in the same time whatever is wrong.
	good := same(user, p.user) & same(word, p.word)
	_, err = c.Write([]byte{1, byte(1 - good)})
	return err == nil && good == 1
}

func same(got []byte, want string) int {
	a, b := sha256.Sum256(got), sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:])
}

func readShort(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, n[0])
	_, err := io.ReadFull(r, b)
	return b, err
}

// readRequest reads where a program wants to go. A code means that it gets an
// answer.
func readRequest(r io.Reader) (to To, code byte, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil || head[0] != version {
		return to, 0, errors.Join(err, errOddAddress)
	}
	var name []byte
	switch head[3] {
	case 1, 4:
		b := make([]byte, 4)
		if head[3] == 4 {
			b = make([]byte, 16)
		}
		if _, err = io.ReadFull(r, b); err == nil {
			a, _ := netip.AddrFromSlice(b)
			to.Addr = a.Unmap()
		}
	case 3:
		name, err = readShort(r)
	default:
		return to, noAddressing, errOddAddress
	}
	if err != nil {
		return to, 0, err
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return to, 0, err
	}
	if head[1] != connect {
		return to, noCommand, errors.New("only connections are possible")
	}
	if to.Port = binary.BigEndian.Uint16(port[:]); to.Port == 0 {
		return to, notAllowed, errOddAddress
	}
	if name == nil {
		return to, 0, nil
	}
	if to.Addr, err = scope.ParseAddr(string(name)); err == nil {
		return to, 0, nil // a program may write an address as a name
	} else if errors.Is(err, scope.ErrAmbiguous) {
		return to, notAllowed, err
	}
	if to.Host, err = scope.ParseHost(string(name)); err != nil {
		return to, notAllowed, errOddAddress
	}
	return to, 0, nil
}

func answer(c net.Conn, code byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(greetTime))
	_, err := c.Write([]byte{version, code, 0, 1, 0, 0, 0, 0, 0, 0})
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

// way is an open stream, and its place in the list.
type way struct {
	stream *stream
	listed *passing
}

var errNoWay = errors.New("there is no connection to the tools host, and Rogue never makes a direct one")

// pass checks a connection and asks the tools host to make it.
func (p *Proxy) pass(c net.Conn, to To) (*way, To, byte, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 2*dialTime)
	defer cancel()
	if err := p.opts.Check(ctx, to); err != nil {
		return nil, to, notAllowed, err
	}
	p.mu.Lock()
	m := p.way
	p.mu.Unlock()
	if m == nil {
		return nil, to, itFailed, errNoWay
	}
	host := to.Host
	if host == "" {
		host = to.Addr.String()
	}
	s, at, err := m.open(ctx, writeOrder(host, to.Port))
	if err != nil {
		code := byte(itFailed)
		switch {
		case errors.Is(err, ErrName), errors.Is(err, ErrUnreachable):
			code = noRoute
		case errors.Is(err, ErrRefused):
			code = noAnswer
		}
		return nil, to, code, err
	}
	addr, err := netip.ParseAddr(string(at))
	if addr = addr.Unmap(); err != nil || to.Host == "" && addr != to.Addr {
		s.Close()
		return nil, to, itFailed, ErrFailed
	}
	to.Addr = addr
	// In the list before the second check, so that a change of the scope meanwhile
	// is noticed by one of the two.
	w := &way{s, &passing{to: to, end: func() { s.Close(); _ = c.Close() }}}
	p.mu.Lock()
	p.passing[w.listed] = true
	p.mu.Unlock()
	if err := p.opts.Check(ctx, to); err != nil {
		s.Close()
		p.forget(w)
		return nil, to, notAllowed, err
	}
	return w, to, 0, nil
}

func (p *Proxy) forget(w *way) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.passing, w.listed)
}

// seenConn notices what a program sends.
type seenConn struct {
	net.Conn
	saw func()
}

func (c *seenConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.saw()
	}
	return n, err
}

// CloseWrite lets the program know that the target has finished.
func (c *seenConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
