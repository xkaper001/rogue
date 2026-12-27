package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"iter"
	"runtime"
	"slices"
	"sync"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/export"
)

// files makes the files of a zip one after the other. What must stay out goes
// into the manifest instead.
func (x *exporter) files(ctx context.Context, m *export.Manifest) iter.Seq2[export.File, error] {
	return func(yield func(export.File, error) bool) {
		if x.o.What == EverythingZip {
			for _, f := range ExportFormats[:6] {
				if x.last == nil && (f.ID == ReportPDF || f.ID == ReportHTML || f.ID == ReportMarkdown) {
					continue
				}
				if file, err := x.file(f); !yield(file, err) || err != nil {
					return
				}
			}
		}
		var list []casefile.EvidenceLine
		for _, e := range x.r.facts.all {
			list = append(list, e)
		}
		slices.SortFunc(list, func(a, b casefile.EvidenceLine) int { return int(a.Number - b.Number) })
		for some := range slices.Chunk(list, max(1, runtime.NumCPU())) {
			got := make([]piece, len(some))
			var all sync.WaitGroup
			for i, e := range some {
				all.Go(func() { got[i] = x.evidence(ctx, e) })
			}
			all.Wait()
			for i, p := range got {
				id := some[i].ID()
				switch {
				case p.err != nil:
					yield(export.File{}, p.err)
					return
				case p.deleted != "":
					m.Deleted = append(m.Deleted, export.Missing{What: id, Why: p.deleted})
				case p.why != "":
					m.LeftOut = append(m.LeftOut, export.Missing{What: id, Why: p.why})
				default:
					if !yield(p.File, nil) {
						return
					}
				}
			}
		}
	}
}

// file is a report or the findings, with the hash that it has when nothing is
// hidden.
func (x *exporter) file(f ExportFormat) (export.File, error) {
	b, err := x.one(f.ID, x.clean)
	if err != nil {
		return export.File{}, err
	}
	out := export.File{Name: f.file, Write: func(w io.Writer) error { _, err := w.Write(b); return err }}
	if x.hides() {
		open, err := x.one(f.ID, func(s string) string { return s })
		if err != nil {
			return export.File{}, err
		}
		sum := sha256.Sum256(open)
		out.Original = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// piece is one piece of evidence, or why it stays out.
type piece struct {
	export.File
	why, deleted string
	err          error
}

// evidence reads one piece, after checking that nobody changed it. It always
// ends in .txt, so that nothing a target sent is opened as a page or a program.
func (x *exporter) evidence(ctx context.Context, e casefile.EvidenceLine) piece {
	if ctx.Err() != nil {
		return piece{err: ctx.Err()}
	}
	if !e.DeletedAt.IsZero() {
		return piece{deleted: "its content was deleted on " + e.DeletedAt.Local().Format(longDay)}
	}
	r, why, err := x.w.e.Original(ctx, e.Number)
	if why != "" || err != nil {
		return piece{why: why, err: err}
	}
	out := export.File{Name: "evidence/" + e.ID() + ".txt", Original: e.SHA256, Write: func(w io.Writer) error {
		_, err := io.Copy(w, r)
		return errors.Join(err, r.Close())
	}}
	if !x.hides() {
		return piece{File: out}
	}
	b, err := io.ReadAll(io.LimitReader(r, export.MostChecked+1))
	if err := errors.Join(err, r.Close()); err != nil {
		return piece{err: err}
	}
	cleaned, why := export.Evidence(b, x.clean)
	out.Write = func(w io.Writer) error { _, err := w.Write(cleaned); return err }
	return piece{File: out, why: why}
}
