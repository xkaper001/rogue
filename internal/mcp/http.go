package mcp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	errTooFar    = errors.New("this address has no encryption and leads outside your own network, so Rogue does not use it. Use https")
	errPlain     = errors.New("no server can be at this address")
	errElsewhere = errors.New("the server sent Rogue to another address, which it does not follow")
)

// CheckAddress reads the address of a server as someone types it.
func CheckAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Hostname() == "" || u.Opaque != "":
		return "", errors.New("type an address such as http://127.0.0.1:9876/mcp")
	case u.Scheme != "http" && u.Scheme != "https":
		return "", errors.New("the address must start with http:// or https://")
	case u.User != nil:
		return "", errors.New("leave the login out of the address. A token has its own place")
	case u.Fragment != "":
		return "", errors.New("leave out what comes after #")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if err := mayDial(a, u.Scheme == "http"); err != nil {
			return "", err
		}
	}
	return u.String(), nil
}

// mayDial judges the address that is really dialled, not the name it came from.
func mayDial(a netip.Addr, plain bool) error {
	a = a.Unmap()
	switch {
	case a.IsUnspecified(), a.IsMulticast(), a.IsLinkLocalUnicast():
		return errPlain
	case plain && !a.IsLoopback() && !a.IsPrivate():
		return errTooFar
	}
	return nil
}

// client makes the requests to one server, and to nothing else. It uses no proxy
// of the system, because the operator does not see that one.
func client(at *url.URL, token string, m *meter) *http.Client {
	d := &net.Dialer{Timeout: connectTime, Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return mayDial(to.Addr(), at.Scheme == "http")
	}}
	t := &http.Transport{
		DialContext: d.DialContext, TLSHandshakeTimeout: connectTime, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: time.Minute, MaxConnsPerHost: 8,
	}
	return &http.Client{Transport: &only{t, at, token, m}, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !sameOrigin(r.URL, at) || r.Method != via[0].Method {
			return errElsewhere
		}
		return nil
	}}
}

// only holds every request to the origin of the server, also the ones to an
// address that the server itself named.
type only struct {
	next  *http.Transport
	at    *url.URL
	token string
	m     *meter
}

func (o *only) RoundTrip(r *http.Request) (*http.Response, error) {
	if !sameOrigin(r.URL, o.at) {
		return nil, errElsewhere
	}
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "rogue")
	if o.token != "" {
		r.Header.Set("Authorization", "Bearer "+o.token)
	}
	a, err := o.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	a.Body = metered{a.Body, o.m}
	return a, nil
}

// CloseIdleConnections lets the client close them.
func (o *only) CloseIdleConnections() { o.next.CloseIdleConnections() }

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b) && a.User == nil
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return map[string]string{"http": "80", "https": "443"}[u.Scheme]
}

// reach connects over HTTP: the way of today first, then the older one.
func reach(ctx context.Context, at Server) (*Session, error) {
	address, err := CheckAddress(at.Address)
	if err != nil {
		return nil, err
	}
	older := address
	if at.Older != "" {
		if older, err = CheckAddress(at.Older); err != nil {
			return nil, err
		}
	}
	// Half of the time for each, so that one that never answers leaves some.
	half, cancel := context.WithTimeout(ctx, connectTime/2)
	defer cancel()
	s, err := over(half, address, at.Token, func(c *http.Client) sdk.Transport {
		return &sdk.StreamableClientTransport{Endpoint: address, HTTPClient: c, MaxRetries: -1, DisableStandaloneSSE: true, MaxEventSize: mostOne}
	})
	if err == nil || ctx.Err() != nil || errors.Is(err, errTooFar) || errors.Is(err, errPlain) || errors.Is(err, errElsewhere) {
		return s, err
	}
	s, err2 := over(ctx, older, at.Token, func(c *http.Client) sdk.Transport {
		return &sdk.SSEClientTransport{Endpoint: older, HTTPClient: c, MaxEventSize: mostOne}
	})
	if err2 != nil {
		if errors.Is(err2, errElsewhere) {
			return nil, err2
		}
		return nil, fmt.Errorf("no MCP server answers at %s: %w", address, err)
	}
	return s, nil
}

func over(ctx context.Context, address, token string, transport func(*http.Client) sdk.Transport) (*Session, error) {
	at, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	m := &meter{}
	m.renew()
	life, stop := context.WithCancel(context.Background())
	c := client(at, token, m)
	c.Transport = &mortal{c.Transport.(*only), life}
	return open(ctx, transport(c), m, func() {
		stop()
		c.CloseIdleConnections()
	})
}

// mortal ends every request with the session, whatever the library does.
type mortal struct {
	*only
	life context.Context
}

func (t *mortal) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.life.Err() != nil {
		return nil, ErrClosed
	}
	ctx, cancel := context.WithCancel(r.Context())
	free := context.AfterFunc(t.life, cancel)
	a, err := t.only.RoundTrip(r.WithContext(ctx))
	if err != nil {
		free()
		cancel()
		return nil, err
	}
	a.Body = &ends{a.Body.(metered), func() { free(); cancel() }}
	return a, nil
}

type ends struct {
	metered
	end func()
}

func (e *ends) Close() error {
	defer e.end()
	return e.metered.Close()
}
