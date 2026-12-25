package cmdscan

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

// host reads one address or name.
func (s *scanner) host(text string) (scope.Target, bool) {
	bare := text
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") && strings.Contains(text, ":") {
		bare = text[1 : len(text)-1]
	}
	a, err := scope.ParseAddr(bare)
	if err == nil {
		return scope.Target{Addrs: scope.Single(a)}, true
	}
	if errors.Is(err, scope.ErrAmbiguous) {
		s.unclear("tools read %s as different addresses, because of the leading zero", text)
		return scope.Target{}, false
	}
	name, err := scope.ParseHost(bare)
	if err != nil {
		s.unclear("Rogue cannot tell what %s is", strings.ReplaceAll(strconv.QuoteToASCII(text), `\x00`, "?"))
		return scope.Target{}, false
	}
	return scope.Target{Host: name}, true
}

func (s *scanner) reachHost(text string) {
	if t, ok := s.host(text); ok {
		s.reach(t)
	}
}

// reachSet reads an address, range, name or, if patterns is set, an nmap
// pattern such as 10.0.0.1-20.
func (s *scanner) reachSet(text string, patterns bool, except []scope.Range) {
	if set, ok := s.addrs(text, patterns); ok {
		s.reach(scope.Target{Addrs: set, Except: except})
		if len(except) > 0 && s.Targets[len(s.Targets)-1].Verdict == scope.InScope {
			// The last sweep would see the exclusion the tool leaves out.
			s.leftOut[text] = true
		}
		return
	}
	s.reachHost(text)
}

func (s *scanner) addrs(text string, patterns bool) (scope.Addrs, bool) {
	if a, err := scope.ParseAddr(text); err == nil {
		return scope.Single(a), true
	}
	if r, err := scope.ParseCIDR(text); err == nil {
		return r, true
	}
	if !patterns {
		return nil, false
	}
	p, err := scope.ParsePattern(text)
	if errors.Is(err, scope.ErrAmbiguous) {
		s.unclear("tools read %s as different addresses, because of the leading zero", text)
	}
	return p, err == nil
}

// targetFile reads a list of targets, and keeps the exact bytes for the run.
func (s *scanner) targetFile(name string, each func(line string)) {
	switch {
	case s.commands > 1:
		s.unclear("another command on this line could change %s", name)
		return
	case name == "-" || s.ReadFile == nil || strings.Contains(name, "\x00"):
		s.unclear("Rogue cannot read the target file")
		return
	}
	content, err := s.ReadFile(name)
	if err != nil {
		s.unclear("Rogue cannot read %s", name)
		return
	}
	if len(content) > maxFile {
		s.unclear("%s is too large to check", name)
		return
	}
	s.Files = append(s.Files, File{name, content})
	for line := range strings.Lines(string(content)) {
		if line = strings.TrimSpace(line); line != "" {
			each(line)
		}
	}
	if len(s.Targets) >= maxTargets {
		s.sweep(string(content))
	}
}

var (
	webURL    = regexp.MustCompile(`^(?i:(https?)://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::([0-9]{1,5}))?([/?#].*)?$`)
	otherName = regexp.MustCompile(`^(?i:ftp|dict|ldap|imap|smtp|pop3)\.`)
	changes   = regexp.MustCompile(`(?i)delete|remove|reset|log-?_?(out|off)|sign-?_?out|destroy|drop|shutdown|disable|purge|wipe`)
)

// web reads a web address. Anything curious about it makes it unclear, because
// tools disagree about odd addresses.
func (s *scanner) web(text string) (scope.Target, bool) {
	m := webURL.FindStringSubmatch(text)
	if m == nil || m[1] == "" && otherName.MatchString(m[2]) {
		s.unclear("Rogue cannot read the web address %s", strings.ReplaceAll(strconv.QuoteToASCII(text), `\x00`, "?"))
		return scope.Target{}, false
	}
	t, ok := s.host(m[2])
	if !ok {
		return t, false
	}
	port := 80
	if strings.EqualFold(m[1], "https") {
		port = 443
	}
	if m[3] != "" {
		port, _ = strconv.Atoi(m[3])
		if port == 0 || port > 65535 {
			s.unclear("%s is not a port", m[3])
			return t, false
		}
	}
	t.Web, t.Ports, t.Path = true, []uint16{uint16(port)}, m[4]
	plain := m[4]
	if p, err := url.PathUnescape(plain); err == nil {
		plain = p
	}
	if changes.MatchString(plain) {
		s.Effects |= ChangesThings
	}
	return t, true
}

func (s *scanner) reachWeb(text string) {
	if t, ok := s.web(text); ok {
		s.reach(t)
	}
}

// header checks a request header. A Host header names another site.
func (s *scanner) header(text string) {
	if strings.HasPrefix(text, "@") || strings.ContainsAny(text, "\r\n\x00") {
		s.unclear("Rogue cannot read the request header")
		return
	}
	name, value, _ := strings.Cut(text, ":")
	if strings.EqualFold(strings.TrimSpace(name), "host") {
		s.siteName(strings.TrimSpace(value))
	}
}

func (s *scanner) siteName(text string) {
	m := webURL.FindStringSubmatch(text)
	if m == nil || m[1] != "" || m[4] != "" {
		s.unclear("Rogue cannot read the site name %s", strconv.QuoteToASCII(text))
		return
	}
	if t, ok := s.host(m[2]); ok {
		t.NameOnly = true
		s.reach(t)
	}
}

// follows marks a tool that goes where the server sends it.
func (s *scanner) follows() {
	if !s.Gateway {
		s.unclear("a redirect could lead anywhere, and the gateway is not on to stop it")
	}
}

// method notes requests that send or change data.
func (s *scanner) method(m string) {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
	default:
		s.Effects |= Exploits
	}
}
