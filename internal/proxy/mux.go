// Package proxy is Rogue's traffic proxy. Programs on the operator's computer
// send their traffic to it, and it leaves from the tools host, held by the
// gateway there.
//
//	program ─SOCKS─▶ Proxy ─streams─▶ Help ─▶ target
//	                 this computer    the tools host, started like a tool
//
// The runner in between, which is root, passes on bytes and reads none of them.
package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	maxStreams = 256
	piece      = 16 << 10
	window     = 128 << 10 // what may be on its way in one direction of a stream
	maxOpening = 300       // a name of 253 letters and a port fit
)

// The kinds of frame. A frame is its kind, the stream, a length and that many
// bytes. Both sides stop at once when a frame breaks a rule.
const (
	opening = 'o' // to the helper: port and host
	opened  = 'y' // the answer: the address it leads to
	refused = 'n' // or one of the reasons below
	data    = 'd'
	more    = 'm' // how much the other side may send on top
	ending  = 'e' // nothing follows in this direction
	reset   = 'r' // the stream is gone
)

const headSize = 9

var (
	errFrame = errors.New("the other side broke the rules of the proxy")
	errReset = errors.New("the connection was closed")
	errFull  = errors.New("too many connections are open")
)

// mux carries many streams over one connection. A stream that nobody reads
// stops only itself, because each has a window of its own.
type mux struct {
	writing sync.Mutex
	w       io.Writer

	mu      sync.Mutex
	streams map[uint32]*stream
	last    uint32
	err     error
	accept  func(s *stream, order []byte) error // the helper's side only. It must not wait
}

type stream struct {
	m  *mux
	id uint32
	// All of these are guarded by m.mu.
	changed *sync.Cond
	answer  []byte // to opening, with its kind first
	in      []byte
	room    int // what the other side may still send
	owed    int // read, but the other side was not told yet
	credit  int // what this side may still send
	inEnded bool
	err     error
	ctx     context.Context // ends with the stream
	cancel  context.CancelFunc
}

func newMux(w io.Writer) *mux { return &mux{w: w, streams: map[uint32]*stream{}} }

// add makes a stream. The caller holds m.mu.
func (m *mux) add(id uint32) *stream {
	s := &stream{m: m, id: id, room: window, credit: window, changed: sync.NewCond(&m.mu)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	m.streams[id], m.last = s, id
	return s
}

func (m *mux) send(kind byte, id uint32, body []byte) error {
	m.writing.Lock()
	err := m.write(kind, id, body)
	m.writing.Unlock()
	if err != nil {
		m.fail(err)
	}
	return err
}

// write sends one frame. The caller holds m.writing.
func (m *mux) write(kind byte, id uint32, body []byte) error {
	b := make([]byte, headSize, headSize+len(body))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], id)
	binary.BigEndian.PutUint32(b[5:], uint32(len(body)))
	_, err := m.w.Write(append(b, body...))
	return err
}

// fail ends every stream.
func (m *mux) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err == nil {
		m.err = err
	}
	for _, s := range m.streams {
		s.gone(err)
	}
}

// gone ends a stream. The caller holds m.mu.
func (s *stream) gone(err error) {
	if s.err == nil {
		s.err = err
	}
	delete(s.m.streams, s.id)
	s.cancel()
	s.changed.Broadcast()
}

// run takes frames until the connection ends. It never waits for a stream, so
// none can hold up the others.
func (m *mux) run(r io.Reader) error {
	var head [headSize]byte
	body := make([]byte, piece)
	for {
		_, err := io.ReadFull(r, head[:])
		n := binary.BigEndian.Uint32(head[5:])
		if err == nil && n > piece {
			err = errFrame
		}
		if err == nil {
			_, err = io.ReadFull(r, body[:n])
		}
		if err == nil {
			err = m.take(head[0], binary.BigEndian.Uint32(head[1:]), body[:n])
		}
		if err != nil {
			m.fail(err)
			return err
		}
	}
}

func (m *mux) take(kind byte, id uint32, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	if kind == opening {
		if m.accept == nil || id <= m.last || len(m.streams) >= maxStreams || len(body) > maxOpening {
			return errFrame
		}
		return m.accept(m.add(id), body)
	}
	s := m.streams[id]
	if s == nil {
		if id == 0 || id > m.last {
			return errFrame
		}
		return nil // this side closed it a moment ago
	}
	switch kind {
	case opened, refused:
		if m.accept != nil || s.answer != nil || len(body) > 64 {
			return errFrame
		}
		s.answer = append([]byte{kind}, body...)
	case data:
		if len(body) > s.room || s.inEnded || len(body) == 0 {
			return errFrame
		}
		s.room -= len(body)
		s.in = append(s.in, body...)
	case more:
		if len(body) != 4 {
			return errFrame
		}
		n := binary.BigEndian.Uint32(body)
		if n > window || s.credit+int(n) > window {
			return errFrame
		}
		s.credit += int(n)
	case ending:
		s.inEnded = true
	case reset:
		s.gone(errReset)
	default:
		return errFrame
	}
	s.changed.Broadcast()
	return nil
}

// begin sends the order for a new stream. Its number is chosen while nothing else
// can be sent, because the helper takes only numbers that grow.
func (m *mux) begin(order []byte) (*stream, error) {
	m.writing.Lock()
	m.mu.Lock()
	err := m.err
	if err == nil && len(m.streams) >= maxStreams {
		err = errFull
	}
	if err != nil {
		m.mu.Unlock()
		m.writing.Unlock()
		return nil, err
	}
	s := m.add(m.last + 1)
	m.mu.Unlock()
	err = m.write(opening, s.id, order)
	m.writing.Unlock()
	if err != nil {
		m.fail(err)
	}
	return s, err
}

// open asks the helper for a connection, and returns the address it leads to.
func (m *mux) open(ctx context.Context, order []byte) (*stream, []byte, error) {
	s, err := m.begin(order)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		s.changed.Broadcast()
	})
	defer stop()
	m.mu.Lock()
	for s.answer == nil && s.err == nil && ctx.Err() == nil {
		s.changed.Wait()
	}
	answer := s.answer
	err = s.err
	m.mu.Unlock()
	switch {
	case answer != nil && answer[0] == opened:
		return s, answer[1:], nil
	case answer != nil:
		err = refusal(answer[1:])
	case err == nil:
		err = ctx.Err()
	}
	s.Close()
	return nil, nil, err
}

// Read implements io.Reader.
func (s *stream) Read(p []byte) (int, error) {
	s.m.mu.Lock()
	for len(s.in) == 0 && !s.inEnded && s.err == nil {
		s.changed.Wait()
	}
	if len(s.in) == 0 || s.err != nil && !s.inEnded { // what arrived in full still counts
		defer s.m.mu.Unlock()
		if s.inEnded {
			return 0, io.EOF
		}
		return 0, s.err
	}
	n := copy(p, s.in)
	if s.in = s.in[n:]; len(s.in) == 0 {
		s.in = nil
	}
	s.owed += n
	tell := 0
	if s.owed >= window/4 && !s.inEnded {
		tell, s.owed = s.owed, 0
		s.room += tell
	}
	s.m.mu.Unlock()
	if tell > 0 {
		_ = s.m.send(more, s.id, binary.BigEndian.AppendUint32(nil, uint32(tell)))
	}
	return n, nil
}

// Write implements io.Writer. It waits while the other side has not read enough.
func (s *stream) Write(p []byte) (done int, err error) {
	for len(p) > 0 {
		s.m.mu.Lock()
		for s.credit == 0 && s.err == nil {
			s.changed.Wait()
		}
		if s.err != nil {
			defer s.m.mu.Unlock()
			return done, s.err
		}
		n := min(len(p), s.credit, piece)
		s.credit -= n
		s.m.mu.Unlock()
		if err := s.m.send(data, s.id, p[:n]); err != nil {
			return done, err
		}
		done, p = done+n, p[n:]
	}
	return done, nil
}

// end says that nothing follows in this direction.
func (s *stream) end() error { return s.m.send(ending, s.id, nil) }

// Close ends the stream in both directions.
func (s *stream) Close() {
	s.m.mu.Lock()
	live := s.err == nil
	s.m.mu.Unlock()
	if live {
		_ = s.m.send(reset, s.id, nil) // before it makes room for another
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.gone(errReset)
}

// Why a connection to a target failed. The helper sends one byte of these, so
// nothing that a target says can come back this way.
var (
	ErrName        = errors.New("the tools host's name server gives no address for it")
	ErrUnreachable = errors.New("the tools host cannot reach it, or the firewall blocked it")
	ErrRefused     = errors.New("nothing answers at that port")
	ErrFailed      = errors.New("the connection failed")
)

var refusals = []error{ErrFailed, ErrName, ErrUnreachable, ErrRefused}

func refusal(b []byte) error {
	if len(b) == 1 && int(b[0]) < len(refusals) {
		return refusals[b[0]]
	}
	return ErrFailed
}

// writeOrder and readOrder hold where a stream goes: a port and a host.
func writeOrder(host string, port uint16) []byte {
	return append(binary.BigEndian.AppendUint16(nil, port), host...)
}

func readOrder(b []byte) (host string, port uint16, err error) {
	if len(b) < 3 {
		return "", 0, fmt.Errorf("a connection without a place to go: %w", errFrame)
	}
	return string(b[2:]), binary.BigEndian.Uint16(b), nil
}
