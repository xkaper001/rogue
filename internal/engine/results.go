package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/parse"
	"github.com/xkaper001/rogue/internal/redact"
)

var formats = map[action.Kind]parse.Format{
	action.FindHosts: parse.Nmap, action.ServiceScan: parse.Nmap, action.FullPortScan: parse.Nmap, action.UDPScan: parse.Nmap,
	action.DNSLookup: parse.Dig, action.WebFingerprint: parse.WhatWeb, action.PageCheck: parse.Page,
	action.ContentDiscovery: parse.FFUF, action.KnownIssues: parse.Nuclei,
}

// read turns saved evidence into facts. The evidence is already safe, so a
// problem here is only a note.
func (e *Engine) read(ctx context.Context, id, number int64, plan *action.Plan, h *redact.Hider) {
	if plan == nil || number == 0 {
		return
	}
	problem := func(text string) { e.emit(Event{Action: id, Note: text}) }
	f, err := evidence.Open(ctx, e.c, number)
	if err != nil {
		problem("the saved output could not be read: " + err.Error())
		return
	}
	defer f.Close()
	facts := parse.Read(ctx, formats[plan.Kind], f, parse.Hint{Name: plan.Fields["name"], URL: plan.Fields["url"]})
	facts.Change(func(s string) string { s, _ = h.Hide(s); return s })
	if err := e.c.Record(ctx, number, facts); err != nil {
		problem("the results could not be saved, but the raw output is: " + err.Error())
		return
	}
	e.emit(Event{Action: id, Facts: &facts})
	if facts.Incomplete {
		problem("only part of the output could be read: " + facts.Problem)
	}
}

// Imported says what an import did.
type Imported struct {
	Evidence string
	Format   parse.Format
	Before   bool // the same file was already here, so nothing changed
	Facts    casefile.Facts
}

// Import reads the results of a scan made elsewhere. It adds everything or
// nothing.
func (e *Engine) Import(ctx context.Context, name string) (Imported, error) {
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
	values, err := e.credentials(ctx)
	if err != nil {
		return Imported{}, err
	}
	h := redact.NewHider(values)
	facts.Change(func(s string) string { s, _ = h.Hide(s); return s })
	_, sensitive := h.Hide(string(b))
	ev, err := evidence.Save(ctx, e.c, string(operator), casefile.NewEvidence{Kind: casefile.Import, Sensitive: sensitive, Facts: &facts}, bytes.NewReader(b))
	if err != nil {
		return Imported{}, err
	}
	return Imported{Evidence: ev.ID(), Format: format, Facts: facts}, nil
}
