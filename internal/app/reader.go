package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
)

// maxReaderLines keeps one huge file from filling the memory of the screens.
const maxReaderLines = 50_000

// Document is evidence as text, in several views.
type Document struct {
	Number   int64
	Reader   []string
	Parsed   bool       // Reader is what Rogue understood, and not the original
	Laid     []LaidLine // XML or JSON with a line for each part, or nothing
	Original []string
	Hidden   bool // a known credential was replaced by a placeholder
	Cut      bool // there is more in the saved file
}

// Read opens a piece of evidence, after checking that nobody changed it.
func (w *Workspace) Read(ctx context.Context, number int64) (Document, error) {
	c, err := w.e.Content(ctx, number)
	if err != nil {
		return Document{}, err
	}
	return document(number, c), nil
}

// ReadLaidOut is Read with the layout as well, which takes longer for a large
// file.
func (w *Workspace) ReadLaidOut(ctx context.Context, number int64) (Document, error) {
	c, err := w.e.Content(ctx, number)
	if err != nil {
		return Document{}, err
	}
	d := document(number, c)
	if !d.Cut {
		d.Laid = safely(layOut(c.Text), c.Secret)
	}
	return d, nil
}

// safely drops a layout that shows a credential which nobody could see in the
// original, because it was broken up there.
func safely(lines []LaidLine, secret func(string) bool) []LaidLine {
	if len(lines) == 0 {
		return nil
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Text)
		b.WriteByte('\n')
	}
	if secret(b.String()) {
		return nil
	}
	return lines
}

func document(number int64, c engine.Content) Document {
	d := Document{Number: number, Hidden: c.Hidden, Cut: c.Cut}
	var clean strings.Builder
	screen := Screen{W: &clean}
	screen.Add(c.Text)
	d.Original = strings.Split(strings.TrimRight(clean.String(), "\n"), "\n")
	if len(d.Original) > maxReaderLines {
		d.Original, d.Cut = d.Original[:maxReaderLines], true
	}
	for i, l := range d.Original {
		d.Original[i] = strings.ReplaceAll(l, "\t", "    ")
	}
	d.Reader = d.Original
	if c.Facts != nil {
		d.Reader, d.Parsed = readable(*c.Facts), true
	}
	return d
}

// readable writes what Rogue understood as plain lines.
func readable(f casefile.Facts) []string {
	var out []string
	host := ""
	for _, s := range f.Services {
		if s.Host != host {
			if host != "" {
				out = append(out, "")
			}
			host = s.Host
			out = append(out, host, fmt.Sprintf("%-10s %-15s %s", "Port", "State", "What runs there"))
		}
		state := strings.ReplaceAll(string(s.State), "_", " or ")
		if s.State == casefile.PortNotTested {
			state = "not tested"
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%-10s %-15s %s", fmt.Sprintf("%d/%s", s.Port, s.Protocol), state, s.Product+" "+s.Version)))
	}
	for _, p := range f.Pages {
		line := fmt.Sprintf("%d  %s", p.Status, p.URL)
		if p.Title != "" {
			line += "  " + p.Title
		}
		out = append(out, line)
		if p.Redirect != "" {
			out = append(out, "     leads to "+p.Redirect)
		}
		if len(p.Technologies) > 0 {
			out = append(out, "     built with "+strings.Join(p.Technologies, ", "))
		}
	}
	for _, l := range f.Leads {
		out = append(out, fmt.Sprintf("%-7s %s  %s", l.Severity, l.Title, l.Site), "        not confirmed")
	}
	for _, a := range f.Addresses {
		out = append(out, a.Name+" is at "+a.Address)
	}
	if len(f.Services)+len(f.Pages) == 0 {
		for _, a := range f.Assets {
			if a.Kind == casefile.HostAsset {
				out = append(out, a.Value+" answered")
			}
		}
	}
	if len(out) == 0 {
		out = []string{"Nothing was found."}
	}
	for i := range out {
		out[i] = Escape(out[i])
	}
	return out
}
