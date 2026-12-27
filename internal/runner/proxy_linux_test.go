package runner

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
)

// The real helper, in the real sandbox and behind the real gateway. The proxy on
// this side lets everything pass here, so only the gateway is left to stop it.
func TestRootTheTrafficProxy(t *testing.T) {
	live(t, true) // before anything is made
	client(t)
	c := behindGateway(t)
	st := Start{TimeLimit: time.Minute, Rate: 50, Allow: &Allow{Number: 2, Scope: clientScope()}}
	tunnel, err := c.Proxy(ctx, "proxy-1", st)
	if err != nil {
		t.Fatal(err)
	}
	p := through(t, tunnel)
	page := func(host string) (string, byte) {
		conn, code := socksTo(t, p, host, 80)
		if code != 0 {
			return "", code
		}
		_, _ = io.WriteString(conn, "GET / HTTP/1.0\r\n\r\n")
		b, _ := io.ReadAll(conn)
		return string(b), 0
	}
	arrived(t, "ok")
	arrived(t, "bad")
	for _, host := range []string{labOK, labOK6} {
		if got, code := page(host); code != 0 || !strings.Contains(got, "200 OK") {
			t.Errorf("%s: %d, %q", host, code, got)
		}
	}
	if len(arrived(t, "ok")) == 0 {
		t.Error("the allowed machine has no record of its visitor, so the records prove nothing")
	}
	// The gateway drops these without a word, so each takes as long as a connection
	// may take. All at once, they fit in the time of the helper.
	var all sync.WaitGroup
	for _, host := range []string{labBad, labBad6, "::ffff:" + labBad, labHost, "127.0.0.1", "::1", "169.254.169.254", "nobody.acme.test"} {
		all.Go(func() {
			if got, code := page(host); code == 0 {
				t.Errorf("%s answered: %q", host, got)
			}
		})
	}
	all.Wait()
	if got := arrived(t, "bad"); len(got) > 0 {
		t.Errorf("got through: %q", got)
	}
	// A list that no longer holds the machine cuts a connection that is open.
	open, code := socksTo(t, p, labOK, 80)
	if code != 0 {
		t.Fatal(code)
	}
	if err := c.Allow(ctx, Allow{Number: 3, Scope: scope.Gateway{}}); err != nil {
		t.Fatal(err)
	}
	arrived(t, "ok")
	_, _ = io.WriteString(open, "GET / HTTP/1.0\r\n\r\n")
	_ = open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, err := io.ReadAll(open); !errors.Is(err, os.ErrDeadlineExceeded) || len(b) > 0 {
		t.Errorf("answered %q, %v", b, err)
	}
	if got := arrived(t, "ok"); len(got) > 0 {
		t.Errorf("still arrives: %q", got)
	}
	if err := tunnel.Close(); err != nil {
		t.Error(err)
	}
	end, err := ended(t, tunnel)
	if err != nil || end.Reason != Cancelled {
		t.Errorf("%+v, %v", end, err)
	}
	if !slices.ContainsFunc(end.Blocked, func(b gateway.Blocked) bool { return b.Address.String() == labBad && b.First == 80 }) {
		t.Errorf("not noted as blocked: %v", end.Blocked)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}
