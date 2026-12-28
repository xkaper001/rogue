package askpass

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	helperName = "rogue-askpass"
	socketVar  = "ROGUE_ASKPASS_SOCKET"
	tokenVar   = "ROGUE_ASKPASS_TOKEN"
)

// Called reports whether ssh or sudo started this program as their helper.
func Called() bool {
	return filepath.Base(os.Args[0]) == helperName && os.Getenv(socketVar) != ""
}

// Help is the main function of the helper. It passes on one question and one
// answer, and knows nothing else.
func Help(out io.Writer) error {
	kind := byte(wantsAnswer)
	switch os.Getenv("SSH_ASKPASS_PROMPT") { // ssh says so
	case "confirm":
		kind = wantsYes
	case "none":
		kind = wantsNone
	}
	s, err := fetch(os.Getenv(socketVar), os.Getenv(tokenVar), kind, strings.Join(os.Args[1:], " "))
	defer s.Wipe()
	if err != nil {
		return err
	}
	_, err = out.Write(s)
	return err
}

// fetch returns an answer with a line break behind it, as ssh and sudo want.
func fetch(socket, token string, kind byte, said string) (Secret, error) {
	c, err := net.Dial("unix", socket)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	said = said[:min(len(said), mostSaid)]
	ask := binary.BigEndian.AppendUint16(append([]byte(token), kind), uint16(len(said)))
	if _, err := c.Write(append(ask, said...)); err != nil {
		return nil, err
	}
	b := make(Secret, Longest+2)
	n := 0
	for err == nil && n < len(b) {
		var more int
		more, err = c.Read(b[n:])
		n += more
	}
	if err != nil && !errors.Is(err, io.EOF) || n == 0 || b[0] != answered || n == len(b) {
		b.Wipe()
		return nil, errors.New("there was no answer")
	}
	b[n] = '\n'
	return b[1 : n+1], nil
}
