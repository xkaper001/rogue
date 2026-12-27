package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/parse"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/runner"
	"github.com/xkaper001/rogue/internal/runner/gateway"
	"github.com/xkaper001/rogue/internal/scope"
)

var formats = map[action.Kind]parse.Format{
	action.FindHosts: parse.Nmap, action.ServiceScan: parse.Nmap, action.FullPortScan: parse.Nmap, action.UDPScan: parse.Nmap,
	action.DNSLookup: parse.Dig, action.WebFingerprint: parse.WhatWeb, action.PageCheck: parse.Page,
	action.ContentDiscovery: parse.FFUF, action.KnownIssues: parse.Nuclei,
}

// read turns saved evidence into facts. The evidence is already safe, so a
// problem here is only a note.
func (e *Engine) read(ctx context.Context, id, number int64, plan *action.Plan, result runner.End, h *redact.Hider) {
	found := result.Found
	if number == 0 || plan == nil && len(found) == 0 {
		return
	}
	problem := func(text string) { e.emit(Event{Action: id, Note: text}) }
	if plan == nil { // a typed command: only the names it looked up are known
		facts := casefile.Facts{Addresses: seen(found, h)}
		if err := e.c.Record(ctx, number, facts); err != nil {
			problem("the addresses that names led to could not be saved: " + err.Error())
			return
		}
		e.emit(Event{Action: id, Facts: &facts})
		return
	}
	f, err := evidence.Open(ctx, e.c, number)
	if err != nil {
		problem("the saved output could not be read: " + err.Error())
		return
	}
	defer f.Close()
	facts := parse.Read(ctx, formats[plan.Kind], f, parse.Hint{Name: plan.Fields["name"], URL: plan.Fields["url"]})
	facts.Change(func(s string) string { s, _ = h.Hide(s); return s })
	notTested(facts.Services, result)
	for _, a := range seen(found, h) {
		if !slices.Contains(facts.Addresses, a) {
			facts.Addresses = append(facts.Addresses, a)
		}
	}
	if err := e.c.Record(ctx, number, facts); err != nil {
		problem("the results could not be saved, but the raw output is: " + err.Error())
		return
	}
	e.emit(Event{Action: id, Facts: &facts})
	if facts.Incomplete {
		problem("only part of the output could be read: " + facts.Problem)
	}
}

// saveBlocked writes down what the gateway stopped, and says so.
func (e *Engine) saveBlocked(ctx context.Context, id int64, result runner.End) {
	if len(result.Blocked) == 0 && !result.MoreBlocked {
		return
	}
	var list []casefile.Blocked
	var names []string
	for _, b := range result.Blocked {
		list = append(list, casefile.Blocked{Address: b.Address.String(), Protocol: b.Protocol, First: int(b.First), Last: int(b.Last)})
		if len(names) < 3 {
			names = append(names, b.String())
		}
	}
	if err := e.c.AddBlocked(ctx, id, list); err != nil {
		e.emit(Event{Action: id, Note: "what the gateway blocked could not be saved: " + err.Error()})
	}
	text := "the gateway blocked " + strings.Join(names, ", ")
	if n := len(list) - len(names); n > 0 {
		text += fmt.Sprintf(" and %d more", n)
	}
	if result.MoreBlocked {
		if len(list) == 0 {
			text = "the gateway may have blocked something, but its list could not be read"
		} else {
			text += ". There was more than it could list"
		}
	}
	e.emit(Event{Action: id, Note: text})
}

// notTested corrects what a tool says about ports the gateway blocked. To the
// tool they look filtered, but nothing reached them. An answer is proof that
// something did.
func notTested(services []casefile.ServiceSeen, result runner.End) {
	for i := range services {
		s := &services[i]
		addr, err := netip.ParseAddr(s.Host)
		silent := s.State == casefile.PortFiltered || s.State == casefile.PortOpenFiltered
		blocked := err == nil && slices.ContainsFunc(result.Blocked, func(b gateway.Blocked) bool { return b.Holds(addr, s.Protocol, s.Port) })
		// With only part of the list, nobody can tell which silence was the gateway.
		if silent && (blocked || result.MoreBlocked) {
			s.State, s.Product, s.Version = casefile.PortNotTested, "", ""
		}
	}
}

// seen lists the addresses that a tool's name lookups led to. They wait for a
// person, like any other new address.
func seen(found []gateway.Found, h *redact.Hider) (out []casefile.AddressSeen) {
	for _, f := range found {
		name, _ := h.Hide(f.Name)
		out = append(out, casefile.AddressSeen{Name: name, Address: f.Address.String()})
	}
	return out
}

// Imported says what an import did.
type Imported struct {
	Evidence string
	Format   parse.Format
	Before   bool // the same file was already here, so nothing changed
	Facts    casefile.Facts
	Excluded []string // hosts that are kept in the original only
}

// Import reads the results of a scan made elsewhere. It adds everything or
// nothing.
func (e *Engine) Import(ctx context.Context, name string) (Imported, error) {
	return e.importFile(ctx, name, false)
}

// SaveNote keeps something the operator wrote as evidence.
func (e *Engine) SaveNote(ctx context.Context, text string) (id string, err error) {
	if text = strings.TrimSpace(text); text == "" {
		return "", errors.New("write something first")
	}
	values, err := e.credentials(ctx)
	if err != nil {
		return "", err
	}
	shown, sensitive := redact.NewHider(values).Hide(text)
	ev, err := evidence.Save(ctx, e.c, string(operator), casefile.NewEvidence{Kind: casefile.Note, Sensitive: sensitive, SearchText: shown}, strings.NewReader(text+"\n"))
	if err != nil {
		return "", err
	}
	e.emit(Event{})
	return ev.ID(), nil
}

// LookAt says what Import would do. It saves nothing.
func (e *Engine) LookAt(ctx context.Context, name string) (Imported, error) {
	return e.importFile(ctx, name, true)
}

// dropExcluded removes what a file says about hosts that must never be touched.
func (e *Engine) dropExcluded(ctx context.Context, f *casefile.Facts) ([]string, error) {
	rev, err := e.c.CurrentScope(ctx)
	if errors.Is(err, casefile.ErrNoScope) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	last, err := e.c.LastLookups(ctx)
	if err != nil {
		return nil, err
	}
	sc := scope.Context{Entries: rev.Entries, Lookups: last}
	var out []string
	excluded := func(text string) bool {
		host := text
		if u, err := url.Parse(text); err == nil && u.Host != "" {
			host = u.Hostname()
		}
		if _, hit := sc.Mentions(host); !hit {
			return false
		}
		if !slices.Contains(out, host) {
			out = append(out, host)
		}
		return true
	}
	f.Assets = slices.DeleteFunc(f.Assets, func(a casefile.Seen) bool { return excluded(a.Value) })
	f.Services = slices.DeleteFunc(f.Services, func(s casefile.ServiceSeen) bool { return excluded(s.Host) })
	f.Pages = slices.DeleteFunc(f.Pages, func(p casefile.PageSeen) bool { return excluded(p.Site) })
	f.Leads = slices.DeleteFunc(f.Leads, func(l casefile.LeadSeen) bool { return l.Site != "" && excluded(l.Site) })
	f.Addresses = slices.DeleteFunc(f.Addresses, func(a casefile.AddressSeen) bool { return excluded(a.Name) || excluded(a.Address) })
	return out, nil
}

func (e *Engine) importFile(ctx context.Context, name string, look bool) (Imported, error) {
	f, err := os.Open(name)
	if err != nil {
		return Imported{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, parse.MaxSize+1))
	if err != nil {
		return Imported{}, err
	}
	if len(b) > parse.MaxSize {
		return Imported{}, fmt.Errorf("the file is larger than %d MB", parse.MaxSize>>20)
	}
	sum := sha256.Sum256(b)
	if old, found, err := e.c.ImportedBefore(ctx, hex.EncodeToString(sum[:])); err != nil || found {
		return Imported{Evidence: old.ID(), Before: found}, err
	}
	format, text, err := parse.Sniff(b)
	if err != nil {
		return Imported{}, err
	}
	facts := parse.Read(ctx, format, bytes.NewReader(text), parse.Hint{})
	if facts.Incomplete {
		return Imported{}, errors.New("nothing was imported: " + facts.Problem)
	}
	left, err := e.dropExcluded(ctx, &facts)
	if err != nil {
		return Imported{}, err
	}
	values, err := e.credentials(ctx)
	if err != nil {
		return Imported{}, err
	}
	h := redact.NewHider(values)
	facts.Change(func(s string) string { s, _ = h.Hide(s); return s })
	if look {
		return Imported{Format: format, Facts: facts, Excluded: left}, nil
	}
	_, sensitive := h.Hide(string(b))
	ev, err := evidence.Save(ctx, e.c, string(operator), casefile.NewEvidence{Kind: casefile.Import, Sensitive: sensitive, Facts: &facts}, bytes.NewReader(b))
	if err != nil {
		return Imported{}, err
	}
	return Imported{Evidence: ev.ID(), Format: format, Facts: facts, Excluded: left}, nil
}
