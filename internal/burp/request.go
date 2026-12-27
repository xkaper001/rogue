// Package burp reads what the agent wants to send through Burp Suite, and knows
// Burp's settings. It contacts nobody.
package burp

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

// Request is what a call would send.
type Request struct {
	Target  scope.Target
	Effects cmdscan.Effect
}

var (
	goodMethod = regexp.MustCompile(`^[A-Z]{1,20}$`)
	goodHeader = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
	loginField = regexp.MustCompile(`(?i)(?:pass(?:word|wd|phrase|code)?|pwd|(?:\b|_)(?:otp|pin))["']?\s*[=:]`)
	digits     = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,9})$`)
)

// site is where Burp would connect.
type site struct {
	target scope.Target
	host   string
	port   int
	https  bool
}

// HTTP1 reads the fields of a request that is written out as text. Burp changes
// line ends in the head of such a text, so Rogue makes the same change first. The
// text that it checked replaces the one in the fields: nothing else is sent.
func HTTP1(in map[string]any) (Request, error) {
	at, err := connects(in, "content", "tabName")
	if err != nil {
		return Request{}, err
	}
	content, ok := in["content"].(string)
	if !ok {
		return Request{}, errors.New("the field content must be the request as text")
	}
	head, body, err := split(content)
	if err != nil {
		return Request{}, err
	}
	lines := strings.Split(head, "\r\n")
	words := strings.Split(lines[0], " ")
	if len(words) != 3 || words[2] != "HTTP/1.1" && words[2] != "HTTP/1.0" {
		return Request{}, errors.New("the first line must be a method, a page and HTTP/1.1, with one space between them")
	}
	var headers [][2]string
	for _, l := range lines[1:] {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			return Request{}, fmt.Errorf("Rogue cannot read the header line %s", quoted(l))
		}
		headers = append(headers, [2]string{name, value})
	}
	hosts, err := at.headers(headers, body)
	if err != nil {
		return Request{}, err
	}
	if body != "" && !slices.ContainsFunc(headers, func(h [2]string) bool { return strings.EqualFold(h[0], "content-length") }) {
		return Request{}, fmt.Errorf("the request needs one Content-Length, and the body has %d bytes", len(body))
	}
	if hosts != 1 {
		return Request{}, errors.New("the request needs exactly one Host header, with the name it goes to")
	}
	r, err := at.request(words[0], words[1], headers, body)
	if err == nil {
		in["content"] = head + "\r\n\r\n" + body
	}
	return r, err
}

// split makes the change that Burp makes to line ends, and finds where the head
// stops. If the two could disagree about that, it is refused.
func split(content string) (head, body string, err error) {
	end, size := -1, 0
	for _, mark := range []string{"\r\n\r\n", "\n\n", `\r\n\r\n`, `\n\n`} {
		if i := strings.Index(content, mark); i >= 0 && (end < 0 || i < end) {
			end, size = i, len(mark)
		}
	}
	if end < 0 {
		return "", "", errors.New("the headers must end with an empty line")
	}
	head, body = content[:end], content[end+size:]
	for _, x := range [][2]string{{`\r\n`, "\n"}, {`\n`, "\n"}, {`\r`, ""}, {"\r", ""}} {
		head = strings.ReplaceAll(head, x[0], x[1])
	}
	if strings.Contains(head, "\n\n") || strings.HasPrefix(head, "\n") || strings.HasSuffix(head, "\n") ||
		strings.Contains(head, `\r`) || strings.Contains(head, `\n`) {
		return "", "", errors.New("Rogue cannot tell where the headers end")
	}
	head = strings.ReplaceAll(head, "\n", "\r\n")
	if !printable(strings.ReplaceAll(head, "\r\n", "")) {
		return "", "", errors.New("the head of the request holds a character that is not plain text")
	}
	// A real CR that disappears could join two halves of a name.
	if strings.Contains(strings.ReplaceAll(content[:end], "\r\n", ""), "\r") || strings.Contains(strings.ReplaceAll(content[:end], `\r\n`, ""), `\r`) {
		return "", "", errors.New("the head of the request holds half a line end")
	}
	return head, body, nil
}

// HTTP2 reads the fields of a request that comes in pieces.
func HTTP2(in map[string]any) (Request, error) {
	at, err := connects(in, "pseudoHeaders", "headers", "requestBody", "tabName")
	if err != nil {
		return Request{}, err
	}
	pseudo, err1 := texts(in, "pseudoHeaders")
	plain, err2 := texts(in, "headers")
	body, ok := in["requestBody"].(string)
	if !ok {
		err = errors.New("the field requestBody must be a text. It can be empty")
	}
	if err := errors.Join(err1, err2, err); err != nil {
		return Request{}, err
	}
	names := map[string]string{}
	for k, v := range pseudo {
		k = strings.TrimPrefix(k, ":")
		if _, twice := names[k]; twice || !slices.Contains([]string{"method", "path", "scheme", "authority"}, k) || !printable(v) {
			return Request{}, fmt.Errorf("Rogue does not send the pseudo-header %s", quoted(k))
		}
		names[k] = v
	}
	if len(names) != 4 {
		return Request{}, errors.New("the request needs the pseudo-headers method, path, scheme and authority")
	}
	if want := map[bool]string{true: "https", false: "http"}[at.https]; names["scheme"] != want {
		return Request{}, fmt.Errorf("the scheme is not %s, which usesHttps asks for", want)
	}
	if err := at.same(names["authority"]); err != nil {
		return Request{}, err
	}
	var headers [][2]string
	for k, v := range plain {
		headers = append(headers, [2]string{k, " " + v})
	}
	slices.SortFunc(headers, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	hosts, err := at.headers(headers, body)
	if err != nil {
		return Request{}, err
	}
	if hosts > 1 {
		return Request{}, errors.New("the Host header appears twice")
	}
	if !strings.HasPrefix(names["path"], "/") {
		return Request{}, errors.New("the path must start with /")
	}
	return at.request(names["method"], names["path"], headers, body)
}

// connects reads where Burp would connect, and refuses fields Rogue does not know.
func connects(in map[string]any, more ...string) (site, error) {
	for k := range in {
		if !slices.Contains(append([]string{"targetHostname", "targetPort", "usesHttps"}, more...), k) {
			return site{}, fmt.Errorf("Rogue does not know the field %s of this tool", quoted(k))
		}
	}
	if v, given := in["tabName"]; given && v != nil {
		if s, ok := v.(string); !ok || !printable(s) {
			return site{}, errors.New("the name of a tab must be plain text")
		}
	}
	host, ok1 := in["targetHostname"].(string)
	port, ok2 := number(in["targetPort"])
	https, ok3 := in["usesHttps"].(bool)
	if !ok1 || !ok2 || !ok3 || port < 1 || port > math.MaxUint16 {
		return site{}, errors.New("the call needs targetHostname, targetPort and usesHttps")
	}
	s := site{host: host, port: port, https: https}
	var err error
	s.target, err = s.page("/")
	return s, err
}

func number(v any) (int, bool) {
	switch v := v.(type) {
	case int:
		return v, true
	case float64:
		return int(v), v == math.Trunc(v) && math.Abs(v) < 1<<31
	case json.Number:
		n, err := strconv.Atoi(v.String())
		return n, err == nil
	}
	return 0, false
}

func texts(in map[string]any, field string) (map[string]string, error) {
	given, ok := in[field].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the field %s must hold names and texts", field)
	}
	out := map[string]string{}
	for k, v := range given {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%s in %s is not a text", quoted(k), field)
		}
		out[k] = s
	}
	return out, nil
}

// page is the target together with one of its pages.
func (s site) page(path string) (scope.Target, error) {
	t, _, err := s.address(path)
	return t, err
}

func (s site) address(path string) (scope.Target, cmdscan.Effect, error) {
	scheme, host := "http", s.host
	if s.https {
		scheme = "https"
	}
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if _, err := scope.ParseAddr(host); err != nil {
		if _, err := scope.ParseHost(host); err != nil || strings.Contains(host, ":") {
			return scope.Target{}, 0, fmt.Errorf("Rogue cannot tell what %s is", quoted(s.host))
		}
	}
	return cmdscan.WebAddress(scheme + "://" + net.JoinHostPort(host, strconv.Itoa(s.port)) + path)
}

// same makes sure that a name inside the request is the one Burp connects to.
func (s site) same(text string) error {
	differs := fmt.Errorf("the request names %s, but it goes to %s", quoted(text), s.target)
	host, port := text, ""
	if i := strings.LastIndexByte(text, ':'); i >= 0 && !strings.HasSuffix(text, "]") {
		host, port = text[:i], text[i+1:]
	}
	if strings.ContainsAny(host, "/?#@ ") || port == "" && strings.HasSuffix(text, ":") || port != "" && port != strconv.Itoa(s.port) {
		return differs
	}
	other, err := site{host: host, port: s.port, https: s.https}.page("/")
	if err != nil || other.String() != s.target.String() {
		return differs
	}
	return nil
}

// headers checks every header, and counts the ones that name a host.
func (s site) headers(list [][2]string, body string) (hosts int, err error) {
	lengths := 0
	for _, h := range list {
		name, value := h[0], strings.TrimPrefix(h[1], " ")
		if !goodHeader.MatchString(name) || !printable(value) || strings.Contains(value, `\r`) || strings.Contains(value, `\n`) {
			return 0, fmt.Errorf("Rogue cannot read the header %s with certainty", quoted(name))
		}
		switch strings.ToLower(name) {
		case "host":
			hosts++
			if err := s.same(value); err != nil {
				return 0, err
			}
		case "content-length":
			if lengths++; lengths > 1 || !digits.MatchString(value) || value != strconv.Itoa(len(body)) {
				return 0, fmt.Errorf("the request needs one Content-Length, and the body has %d bytes", len(body))
			}
		case "transfer-encoding":
			return 0, errors.New("Rogue sends no request in chunks, because another one could hide in them. Use Content-Length")
		}
	}
	return hosts, nil
}

// request puts together what the call reaches and does.
func (s site) request(method, page string, headers [][2]string, body string) (Request, error) {
	if !goodMethod.MatchString(method) || method == "CONNECT" {
		return Request{}, fmt.Errorf("Rogue does not send the method %s", quoted(method))
	}
	if !printable(body, '\r', '\n', '\t') {
		return Request{}, errors.New("the body holds a character that is not plain text. Write it encoded, for example as %C3%A9 or \\u00e9")
	}
	has := func(name string) bool {
		return slices.ContainsFunc(headers, func(h [2]string) bool { return strings.EqualFold(h[0], name) })
	}
	path, err := s.path(page)
	if err != nil {
		return Request{}, err
	}
	r := Request{Effects: cmdscan.Method(method)}
	var does cmdscan.Effect
	if r.Target, does, err = s.address(path); err != nil {
		return Request{}, err
	}
	r.Effects |= does
	if body != "" {
		r.Effects |= cmdscan.Exploits
	}
	if has("authorization") || has("proxy-authorization") || loginField.MatchString(body) || loginField.MatchString(path) {
		r.Effects |= cmdscan.GuessesPasswords
	}
	return r, nil
}

// path takes the page out of the first line. A whole address must be the target.
func (s site) path(page string) (string, error) {
	if strings.ContainsAny(page, `#\ `) || strings.HasPrefix(page, "//") {
		return "", fmt.Errorf("Rogue cannot read the page %s with certainty", quoted(page))
	}
	if strings.HasPrefix(page, "/") {
		return page, nil
	}
	scheme, rest, ok := strings.Cut(page, "://")
	if want := map[bool]string{true: "https", false: "http"}[s.https]; !ok || !strings.EqualFold(scheme, want) {
		return "", fmt.Errorf("the page %s must start with /", quoted(page))
	}
	i := strings.IndexAny(rest, "/?")
	if i < 0 {
		i = len(rest)
	}
	if err := s.same(rest[:i]); err != nil {
		return "", err
	}
	if rest = rest[i:]; !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return rest, nil
}

func printable(s string, also ...rune) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return (r < ' ' || r > '~') && !slices.Contains(also, r) })
}

func quoted(s string) string {
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return strconv.QuoteToASCII(s)
}
