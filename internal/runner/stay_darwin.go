package runner

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// caller is the user at the other end of a private socket.
func caller(c net.Conn) (uint32, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a private socket")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) { cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) }); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return cred.Uid, nil
}

var errStay = errors.New("a remote tools host needs Linux")

// Begin needs Linux.
func Begin(string) error { return errStay }

// Stay needs Linux.
func Stay(_, _ string) error { return errStay }

// answerStop has nothing to do on a Mac, where closing Rogue stops every tool.
func (s *server) answerStop() (end func(), err error) { return func() {}, nil }
