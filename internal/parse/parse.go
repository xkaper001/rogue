// Package parse reads the output of tools. All of it is untrusted: a target
// chooses much of what a tool prints.
package parse

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/scope"
)

const (
	// MaxSize is the most any parser reads.
	MaxSize  = 64 << 20
	maxTime  = 30 * time.Second
	maxItems = 200_000
	maxText  = 500
	maxLine  = 4 << 20
)

// Format names a kind of output.
type Format string

// The formats.
const (
	Nmap     Format = "nmap"
	FFUF     Format = "ffuf"
	Nuclei   Format = "nuclei"
	Gobuster Format = "gobuster"
	Dig      Format = "dig"
	Page     Format = "page" // what curl -i prints
	WhatWeb  Format = "whatweb"
)

// Hint is what Rogue knows about the command that made the output.
type Hint struct {
	Name string // the name that was looked up
	URL  string // the page that was asked for
}

// errStop ends a parser early. What it found so far is kept.
var errStop = errors.New("a limit was reached")

type parser struct {
	casefile.Facts
	hint  Hint
	items int
}

func (p *parser) count() error {
	if p.items++; p.items > maxItems {
		return errStop
	}
	return nil
}

// Read reads output in a known format. It never panics. When it cannot read
// everything, Incomplete is set and the reason is in Problem.
func Read(ctx context.Context, f Format, r io.Reader, hint Hint) (facts casefile.Facts) {
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	p := &parser{hint: hint}
	defer func() {
		if v := recover(); v != nil {
			p.Incomplete, p.Problem = true, "Rogue could not read this output"
		}
		facts = p.Facts
	}()
	in := &limited{ctx: ctx, r: r, left: MaxSize}
	var err error
	switch f {
	case Nmap:
		err = p.nmap(in)
	case FFUF:
		err = p.lines(in, p.ffuf)
	case Nuclei:
		err = p.lines(in, p.nuclei)
	case Gobuster:
		err = p.lines(in, p.gobuster)
	case Dig:
		err = p.lines(in, p.dig)
	case Page:
		err = p.page(in)
	case WhatWeb:
		err = p.whatweb(in)
	default:
		err = fmt.Errorf("there is no parser for %q", f)
	}
	if err != nil {
		p.Incomplete, p.Problem = true, err.Error()
	}
	return p.Facts
}

// limited stops at the size and time limits.
type limited struct {
	ctx  context.Context
	r    io.Reader
	left int64
}

func (l *limited) Read(b []byte) (int, error) {
	if l.ctx.Err() != nil {
		return 0, errors.New("reading this output took too long")
	}
	if l.left <= 0 {
		return 0, errors.New("this output is too large to read whole")
	}
	n, err := l.r.Read(b[:min(int64(len(b)), l.left)])
	l.left -= int64(n)
	return n, err
}

// clean makes text from a target safe to store and show on one line.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r): // also marks that reverse text
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + "…"
	}
	return s
}

func (p *parser) lines(r io.Reader, each func(line string) error) error {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 64<<10), maxLine)
	bad := 0
	for s.Scan() {
		if strings.TrimSpace(s.Text()) == "" {
			continue
		}
		if err := each(s.Text()); errors.Is(err, errStop) {
			return err
		} else if err != nil {
			bad++
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if bad > 0 {
		return fmt.Errorf("%d lines could not be read", bad)
	}
	return nil
}

// nmap

type nmapHost struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	EndTime   int64 `xml:"endtime,attr"`
	Addresses []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		ID       int    `xml:"portid,attr"`
		State    struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name    string `xml:"name,attr"`
			Product string `xml:"product,attr"`
			Version string `xml:"version,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

var nmapStates = map[string]casefile.PortState{
	"open": casefile.PortOpen, "closed": casefile.PortClosed, "filtered": casefile.PortFiltered,
	"open|filtered": casefile.PortOpenFiltered, "unfiltered": casefile.PortFiltered, "closed|filtered": casefile.PortFiltered,
}

func (p *parser) nmap(r io.Reader) error {
	d := xml.NewDecoder(r)
	d.Entity = map[string]string{}
	finished := false
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) && finished {
			return nil
		}
		if err != nil {
			if p.items > 0 || finished {
				return errors.New("the scan ended early, so only the hosts that were finished are recorded")
			}
			return fmt.Errorf("this is not complete nmap XML: %w", err)
		}
		switch tok := tok.(type) {
		case xml.Directive:
			// nmap writes this one. Anything longer could define entities.
			if strings.Join(strings.Fields(string(tok)), " ") != "DOCTYPE nmaprun" {
				p.Facts = casefile.Facts{}
				return errors.New("the file defines its own document type, which nmap never does")
			}
		case xml.StartElement:
			switch tok.Name.Local {
			case "host":
				var h nmapHost
				if err := d.DecodeElement(&h, &tok); err != nil {
					return errors.New("the scan ended early, so only the hosts that were finished are recorded")
				}
				if err := p.nmapHost(h); err != nil {
					return err
				}
			case "finished":
				finished = true
			}
		}
	}
}

func (p *parser) nmapHost(h nmapHost) error {
	var addr netip.Addr
	for _, a := range h.Addresses {
		if a.Type == "ipv4" || a.Type == "ipv6" {
			if parsed, err := netip.ParseAddr(a.Addr); err == nil {
				addr = parsed.Unmap().WithZone("")
			}
		}
	}
	if !addr.IsValid() || h.Status.State == "down" {
		return nil
	}
	if h.EndTime > 0 {
		p.SeenAt = time.Unix(h.EndTime, 0)
	}
	host := casefile.Seen{Kind: casefile.HostAsset, Value: addr.String()}
	// With -Pn nmap calls every host up without asking it.
	if h.Status.Reason != "user-set" {
		p.Assets = append(p.Assets, host)
	}
	for _, port := range h.Ports {
		state, ok := nmapStates[port.State.State]
		if !ok || port.ID < 0 || port.ID > 65535 || !slices.Contains([]string{"tcp", "udp", "sctp"}, port.Protocol) {
			continue
		}
		if err := p.count(); err != nil {
			return err
		}
		product := clean(port.Service.Product)
		if product == "" {
			product = clean(port.Service.Name)
		}
		p.Services = append(p.Services, casefile.ServiceSeen{
			Host: host.Value, Port: port.ID, Protocol: port.Protocol, State: state, Product: product, Version: clean(port.Service.Version),
		})
	}
	return p.count()
}

// Web tools

// site splits a web address into the site and a safe copy of the address.
func site(text string) (casefile.Seen, string, error) {
	u, err := url.Parse(strings.TrimSpace(text))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return casefile.Seen{}, "", errors.New("not a web address")
	}
	u.User = nil // it may hold a password
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !(u.Scheme == "http" && port == "80") && !(u.Scheme == "https" && port == "443") {
		host += ":" + port
	}
	return casefile.Seen{Kind: casefile.AppAsset, Value: clean(u.Scheme + "://" + host)}, clean(u.String()), nil
}

func (p *parser) addPage(address string, page casefile.PageSeen) error {
	app, link, err := site(address)
	if err != nil {
		return err
	}
	if err := p.count(); err != nil {
		return err
	}
	page.Site, page.URL = app.Value, link
	page.Title, page.Redirect = clean(page.Title), clean(page.Redirect)
	p.Pages = append(p.Pages, page)
	if !slices.Contains(p.Assets, app) {
		p.Assets = append(p.Assets, app)
	}
	return nil
}

type ffufResult struct {
	Status   int    `json:"status"`
	Length   int64  `json:"length"`
	Redirect string `json:"redirectlocation"`
	URL      string `json:"url"`
}

func (p *parser) ffuf(line string) error {
	var r ffufResult
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		return err
	}
	return p.addPage(r.URL, casefile.PageSeen{Status: r.Status, Size: r.Length, Redirect: r.Redirect})
}

func (p *parser) nuclei(line string) error {
	var r struct {
		TemplateID string `json:"template-id"`
		Info       struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
		} `json:"info"`
		Host    string `json:"host"`
		Matched string `json:"matched-at"`
	}
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		return err
	}
	if r.TemplateID == "" {
		return errors.New("not a result")
	}
	if err := p.count(); err != nil {
		return err
	}
	severity := strings.ToLower(r.Info.Severity)
	switch severity {
	case "low", "medium", "high":
	case "critical": // Rogue has no level above high
		severity = "high"
	default:
		severity = "info"
	}
	where := r.Matched
	if where == "" {
		where = r.Host
	}
	lead := casefile.LeadSeen{Title: clean(fmt.Sprintf("%s (%s) at %s", r.Info.Name, r.TemplateID, where)), Severity: severity}
	if app, _, err := site(where); err == nil {
		lead.Site = app.Value
		if !slices.Contains(p.Assets, app) {
			p.Assets = append(p.Assets, app)
		}
	}
	p.Leads = append(p.Leads, lead)
	return nil
}

var (
	gobusterBase = regexp.MustCompile(`^\[\+\] Url:\s+(\S+)`)
	gobusterPage = regexp.MustCompile(`^(/?\S*)\s+\(Status: ([0-9]{3})\)(?:\s+\[Size: ([0-9]+)\])?(?:\s+\[--> ([^\]]+)\])?`)
)

func (p *parser) gobuster(line string) error {
	if m := gobusterBase.FindStringSubmatch(line); m != nil {
		p.hint.URL = m[1]
		return nil
	}
	m := gobusterPage.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return nil // banner and progress
	}
	if p.hint.URL == "" {
		return errors.New("the file does not say which site this is")
	}
	status, _ := strconv.Atoi(m[2])
	size, _ := strconv.ParseInt(m[3], 10, 64)
	return p.addPage(strings.TrimSuffix(p.hint.URL, "/")+"/"+strings.TrimPrefix(m[1], "/"), casefile.PageSeen{Status: status, Size: size, Redirect: m[4]})
}

// dig prints "name. 300 IN A 10.0.0.5" for each answer.
func (p *parser) dig(line string) error {
	f := strings.Fields(line)
	if strings.HasPrefix(line, ";") || len(f) < 5 || f[2] != "IN" || f[3] != "A" && f[3] != "AAAA" {
		return nil
	}
	a, err := netip.ParseAddr(f[4])
	if err != nil {
		return err
	}
	name, err := scope.ParseHost(p.hint.Name)
	if err != nil {
		return err
	}
	if err := p.count(); err != nil {
		return err
	}
	p.Addresses = append(p.Addresses, casefile.AddressSeen{Name: name, Address: a.Unmap().String()})
	return nil
}

var (
	statusLine = regexp.MustCompile(`^HTTP/[0-9.]+ ([0-9]{3})`)
	titleTag   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func (p *parser) page(r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, 4<<20)) // the title is near the start
	if err != nil {
		return err
	}
	if len(b) == 0 {
		return nil // nothing answered
	}
	var page casefile.PageSeen
	for {
		head, body, found := bytes.Cut(b, []byte("\r\n\r\n"))
		m := statusLine.FindSubmatch(head)
		if m == nil {
			return errors.New("this is not a web answer")
		}
		page.Status, _ = strconv.Atoi(string(m[1]))
		for line := range strings.Lines(string(head)) {
			if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(name, "location") {
				page.Redirect = value
			}
		}
		b = body
		if !found || page.Status >= 200 || !statusLine.Match(b) { // 100 Continue comes first
			break
		}
	}
	page.Size = int64(len(b))
	if m := titleTag.FindSubmatch(b); m != nil {
		page.Title = string(m[1])
	}
	return p.addPage(p.hint.URL, page)
}

func (p *parser) whatweb(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	var results []struct {
		Target  string `json:"target"`
		Status  int    `json:"http_status"`
		Plugins map[string]struct {
			String  any `json:"string"`
			Version any `json:"version"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(b, &results); err != nil {
		return err
	}
	texts := func(v any) (out []string) {
		list, ok := v.([]any)
		if !ok {
			list = []any{v}
		}
		for _, item := range list {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, clean(s))
			}
		}
		return out
	}
	for _, r := range results {
		if r.Target == "" {
			continue // whatweb ends its list with an empty entry
		}
		page := casefile.PageSeen{Status: r.Status}
		for name, plugin := range r.Plugins {
			switch name {
			case "Title":
				page.Title = strings.Join(texts(plugin.String), " ")
				continue
			case "RedirectLocation":
				page.Redirect = strings.Join(texts(plugin.String), " ")
				continue
			case "IP", "Country", "Cookies":
				continue
			}
			what := append([]string{clean(name)}, texts(plugin.Version)...)
			if name == "HTTPServer" {
				what = append(what, texts(plugin.String)...)
			}
			page.Technologies = append(page.Technologies, strings.Join(what, " "))
		}
		slices.Sort(page.Technologies)
		if err := p.addPage(r.Target, page); err != nil {
			return err
		}
	}
	return nil
}

// Sniff works out the format from the content. A file's name says nothing.
func Sniff(b []byte) (Format, []byte, error) {
	head := bytes.TrimSpace(b[:min(len(b), 64<<10)])
	switch {
	case bytes.HasPrefix(head, []byte("<")) && bytes.Contains(head, []byte("<nmaprun")):
		return Nmap, b, nil
	case bytes.HasPrefix(head, []byte("{")):
		// ffuf -of json writes one object that holds a list.
		var file struct {
			Command string            `json:"commandline"`
			Results []json.RawMessage `json:"results"`
		}
		if json.Unmarshal(b, &file) == nil && file.Results != nil && strings.Contains(file.Command, "ffuf") {
			var lines [][]byte
			for _, r := range file.Results {
				var one bytes.Buffer
				if err := json.Compact(&one, r); err != nil {
					return "", nil, err
				}
				lines = append(lines, one.Bytes())
			}
			return FFUF, bytes.Join(lines, []byte("\n")), nil
		}
		first, _, _ := bytes.Cut(head, []byte("\n"))
		switch {
		case bytes.Contains(first, []byte(`"template-id"`)):
			return Nuclei, b, nil
		case bytes.Contains(first, []byte(`"redirectlocation"`)):
			return FFUF, b, nil
		}
	case bytes.Contains(head, []byte("Gobuster v")) || gobusterBase.Match(firstMatch(head, []byte("[+] Url:"))):
		return Gobuster, b, nil
	}
	return "", nil, errors.New("this kind of file is not known. Rogue reads nmap XML, ffuf and nuclei JSON, and gobuster text")
}

func firstMatch(b, start []byte) []byte {
	if i := bytes.Index(b, start); i >= 0 {
		return b[i:]
	}
	return nil
}
