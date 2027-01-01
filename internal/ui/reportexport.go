package ui

import (
	"context"
	"path/filepath"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// exportFiles are the formats on this screen. The command line has the rest,
// and the zip holds them all.
var exportFiles = []struct{ what, name string }{
	{app.ReportPDF, "PDF"}, {app.ReportHTML, "Web page"}, {app.ReportMarkdown, "Markdown"}, {app.EverythingZip, "Everything, as a zip"},
}

// exporting is what the pane on the right offers below the checks.
type exporting struct {
	at      int // the chosen row: a format, or one of the two about privacy
	format  int
	secrets bool // leave passwords and keys in
	aliases bool
	busy    bool
}

func (x *exporting) rows() int { return len(exportFiles) + 2 }

// choose turns the row under the cursor on or off.
func (x *exporting) choose(m *Model) tea.Cmd {
	switch n := len(exportFiles); x.at {
	case n:
		if x.secrets = !x.secrets; x.secrets {
			return m.tell("Passwords and keys will be readable. ^E asks once more.", true)
		}
	case n + 1:
		x.aliases = !x.aliases
	default:
		x.format = x.at
	}
	return nil
}

// draw returns the rows, and which one the cursor is on, or -1.
func (x *exporting) draw(m *Model, w int, active bool) (out []string, cursor int) {
	l := m.look
	cursor = -1
	row := func(i int, mark, name string) {
		if active && i == x.at {
			cursor = len(out)
		}
		out = append(out, l.row(w, active && i == x.at, []span{{mark, l.plain}, {name, l.plain}}, nil))
	}
	out = append(out, l.bold.Render("Export as"))
	for i, f := range exportFiles {
		mark := "( ) "
		if i == x.format {
			mark = "(•) "
		}
		row(i, mark, f.name)
	}
	box := func(on bool) string {
		if on {
			return "[x] "
		}
		return "[ ] "
	}
	out = append(out, "", l.bold.Render("Privacy"))
	row(len(exportFiles), box(!x.secrets), "Hide passwords and keys")
	if x.secrets {
		out = append(out, wrap("Every password and key will be readable.", w, l.danger)...)
	}
	row(len(exportFiles)+1, box(x.aliases), "Replace names with aliases")
	if x.aliases {
		out = append(out, wrap(app.AliasNote, w, l.dim)...)
	}
	return append(out, "", paint(w, nil, span{" ^E ", l.stamped}, span{" Export", l.plain})), cursor
}

// export saves what is not saved yet, asks what must be asked, and writes the
// file.
func (r *reportScreen) export(m *Model) tea.Cmd {
	x := &r.out
	if r.data == nil || x.busy {
		return nil
	}
	if last := r.data.Last(); last == nil || r.unkept() || r.data.Unsaved {
		return m.ask(question{title: "Save this as a version and export it?", help: "An export always holds a saved version, so you can see later what you sent.", yes: "Save and export", no: "Not yet",
			then: func(m *Model) tea.Cmd {
				ws, text, typed := m.work.ws, r.text, r.typed
				return task(m, func(ctx context.Context) (int64, error) { return ws.SaveReport(ctx, text) }, func(m *Model, _ int64, err error) tea.Cmd {
					if err != nil {
						return m.problem(err)
					}
					r.kept = max(r.kept, typed)
					return tea.Batch(m.work.reload(m), r.confirm(m))
				})
			}})
	}
	return r.confirm(m)
}

// confirm is the second question before passwords may go out.
func (r *reportScreen) confirm(m *Model) tea.Cmd {
	if !r.out.secrets {
		return r.writeOut(m)
	}
	return m.ask(question{title: "Export with every password and key in it?", help: app.ExportWarning, yes: "Yes, leave them in", no: "No", then: r.writeOut})
}

func (r *reportScreen) writeOut(m *Model) tea.Cmd {
	x, ws := &r.out, m.work.ws
	o := app.ExportOptions{What: exportFiles[x.format].what, Secrets: x.secrets, Aliases: x.aliases}
	x.busy = true
	run := task(m, func(ctx context.Context) (*app.Exported, error) { return ws.Export(ctx, o) }, func(m *Model, e *app.Exported, err error) tea.Cmd {
		x.busy, x.secrets = false, false // the next one hides them again
		if err != nil {
			return m.problem(err)
		}
		m.notice.text = ""
		m.push(&exported{*e, m.opts.Now()})
		return m.work.reload(m)
	})
	return tea.Batch(run, m.say("Exporting…"))
}

// exported says where the file is.
type exported struct {
	app.Exported
	since time.Time
}

func (e *exported) typing() bool { return false }
func (e *exported) width() int   { return 76 }

func (e *exported) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "enter", "esc":
		if !tooEarly(m, e.since) {
			m.pop()
		}
	}
	return nil
}

func (e *exported) draw(m *Model, w int) []string {
	l := m.look
	out := []string{l.good.Render("✓ ") + l.bold.Render("Exported"), ""}
	out = append(out, l.factWrap(w, "File", filepath.Base(e.Path), l.plain)...)
	out = append(out, l.factWrap(w, "Folder", filepath.Dir(e.Path), l.plain)...)
	out = append(out, l.factWrap(w, "SHA-256", e.SHA256, l.dim)...)
	out = append(out, "")
	room := max(3, m.h-len(out)-8) // the frame, the hints and what more there is
	var notes []string
	for _, n := range e.Notes {
		notes = append(notes, wrap(n, w, l.dim)...)
	}
	if len(notes) > room {
		notes = append(notes[:room-1], l.dim.Render("And more. A zip lists it all in manifest.json."))
	}
	return append(append(out, notes...), "", l.hints(w, []hint{{"enter", "done"}}, []hint{{"esc", "close"}}))
}
