package ui

import (
	"context"
	"errors"
	"slices"
	"time"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const (
	reportWrite = iota
	reportPreview
	reportVersions
)

var reportTabs = []string{"Write", "Preview", "Versions"}

// keepAfter is how long text waits before it is kept, so at most this much is
// lost if Rogue is killed.
const keepAfter = time.Second

// reportScreen is where the operator writes the report. It stays with the
// workspace, so that nothing gets lost when another screen opens.
type reportScreen struct {
	tab     int
	section int
	aside   bool // the pane on the right has the keys
	scroll  int
	version int64 // chosen under Versions
	top     int
	details bool

	data *app.Report
	err  string

	text    app.ReportText // what is on the screen
	typed   int            // counts the changes
	kept    int            // the change that is safe on disk
	waiting bool           // a timer will keep it
	area    *textarea.Model

	drafting bool // the agent writes a draft
	out      exporting
	sections sections
}

func (m *Model) showReport() tea.Cmd {
	if m.work.report == nil {
		m.work.report = &reportScreen{}
	}
	r := m.work.report
	r.out.secrets = false // nobody forgets that this was left on
	if m.screen = r; !r.unkept() {
		r.data = nil // a path may have been added, so nobody types before it is read
	}
	return r.refresh(m)
}

func (r *reportScreen) refresh(m *Model) tea.Cmd {
	typed := r.typed
	return task(m, m.work.ws.Report, func(_ *Model, d *app.Report, err error) tea.Cmd {
		if r.err = ""; err != nil {
			r.err = sentence(err.Error())
			return nil
		}
		r.data = d
		if typed == r.typed && r.kept == r.typed && r.area == nil {
			r.text = d.Text // nobody typed in the meantime
		}
		return nil
	})
}

func (r *reportScreen) typing() bool { return r.area != nil }

// unkept reports whether something is only on the screen.
func (r *reportScreen) unkept() bool { return r != nil && r.kept != r.typed }

// touched keeps the text soon.
func (r *reportScreen) touched(m *Model) tea.Cmd {
	if r.typed++; r.waiting {
		return nil
	}
	r.waiting = true
	return tea.Tick(keepAfter, func(time.Time) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			if r.waiting = false; m.work == nil || m.work.report != r {
				return nil
			}
			return r.keep(m)
		})
	})
}

// keep writes the text down as a draft.
func (r *reportScreen) keep(m *Model) tea.Cmd {
	if !r.unkept() {
		return nil
	}
	ws, text, typed := m.work.ws, r.text, r.typed
	text.Paths = slices.Clone(text.Paths)
	return do(m, func(ctx context.Context) error { return ws.KeepReport(ctx, text) }, func(m *Model) tea.Cmd {
		r.kept = max(r.kept, typed)
		return r.refresh(m)
	})
}

// last returns what keeps the text when the workspace closes, or nil.
func (r *reportScreen) last(ws *app.Workspace) func() error {
	if !r.unkept() {
		return func() error { return nil }
	}
	text := r.text
	return func() error { return ws.KeepReport(context.Background(), text) }
}

// addPath puts a way through the graph in the report.
func (m *Model) addPath(p app.Route) tea.Cmd {
	ws, keep := m.work.ws, m.work.report.last(m.work.ws)
	return m.change(func(ctx context.Context) error { return errors.Join(keep(), ws.AddPath(ctx, p)) }, func(m *Model) tea.Cmd {
		if m.work.report != nil {
			m.work.report.kept = m.work.report.typed
		}
		return m.say("Added to the report.")
	})
}

// save makes a new version of what is on the screen.
func (r *reportScreen) save(m *Model) tea.Cmd {
	if r.data == nil {
		return nil
	}
	if last := r.data.Last(); last != nil && !r.unkept() && !r.data.Unsaved && last.Since() == "" {
		return m.say("Nothing changed since version " + itoa(int(last.Number)) + ".")
	}
	ws, text, typed := m.work.ws, r.text, r.typed
	return task(m, func(ctx context.Context) (int64, error) { return ws.SaveReport(ctx, text) }, func(m *Model, n int64, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		r.kept = max(r.kept, typed)
		return tea.Batch(m.work.reload(m), m.say("Saved version "+itoa(int(n))+"."))
	})
}

func (r *reportScreen) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "ctrl+s":
		return r.save(m)
	case "ctrl+o":
		if r.tab == reportWrite {
			return r.outside(m)
		}
	}
	if r.area != nil {
		return r.write(m, k)
	}
	switch k.String() {
	case "ctrl+e":
		return r.export(m)
	case "p":
		return r.show(reportPreview)
	case "v":
		return r.show(reportVersions)
	}
	switch r.tab {
	case reportPreview:
		if k.String() == "esc" {
			return r.show(reportWrite)
		}
		r.scroll = max(0, scrollBy(k, r.scroll))
		return nil
	case reportVersions:
		return r.versionKey(m, k)
	}
	return r.writeKey(m, k)
}

func (r *reportScreen) show(tab int) tea.Cmd {
	if r.tab == tab {
		tab = reportWrite
	}
	r.tab, r.scroll, r.aside, r.details = tab, 0, false, false
	return nil
}

func (r *reportScreen) writeKey(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		if r.aside {
			r.aside, r.scroll = false, 0
			return nil
		}
		m.screen = m.work
		return r.keep(m)
	case "tab", "shift+tab":
		r.aside, r.scroll, r.out.at = !r.aside, 0, r.out.format
		return nil
	}
	if r.data == nil {
		return nil
	}
	if r.aside {
		if s := k.String(); s == "enter" || s == "space" {
			return r.out.choose(m)
		}
		if at, ok := move(k, r.out.at, r.out.rows()); ok {
			r.out.at = at
		}
		return nil
	}
	switch k.String() {
	case "enter":
		return r.edit(m)
	case "a":
		return r.draft(m)
	case "n":
		return r.name(m)
	case "x":
		return r.takeOut(m)
	case "pgdown", "pgup":
		r.scroll = max(0, scrollBy(k, r.scroll))
		return nil
	}
	if at, ok := move(k, r.section, len(app.ReportSections)); ok {
		r.section, r.scroll = at, 0
	}
	return nil
}

// edit opens the chosen section for typing.
func (r *reportScreen) edit(m *Model) tea.Cmd {
	text := app.ReportSection(&r.text, r.section)
	if text == nil {
		return m.say("The list of evidence fills itself in.")
	}
	a := textarea.New()
	a.Prompt, a.ShowLineNumbers, a.CharLimit, a.MaxHeight = "", false, 0, 0
	a.Placeholder = ""
	st := a.Styles()
	st.Focused.Text, st.Focused.CursorLine, st.Focused.Base = m.look.plain, m.look.plain, m.look.plain
	st.Cursor.Blink = false
	a.SetStyles(st)
	a.SetValue(*text)
	a.Focus()
	r.area, r.scroll = &a, 0
	return nil
}

func (r *reportScreen) write(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "esc" {
		r.area = nil
		return r.keep(m)
	}
	if k.Text != "" {
		if k.Text, _ = app.PlainText(k.Text); k.Text == "" {
			return nil
		}
	}
	*r.area, _ = r.area.Update(k)
	return r.typedInto(m)
}

func (r *reportScreen) typedInto(m *Model) tea.Cmd {
	text := app.ReportSection(&r.text, r.section)
	if now := r.area.Value(); now != *text {
		*text = now
		return r.touched(m)
	}
	return nil
}

func (r *reportScreen) paste(m *Model, s string) tea.Cmd {
	if r.area == nil {
		return nil
	}
	s, _ = app.PlainText(s)
	*r.area, _ = r.area.Update(tea.PasteMsg{Content: s})
	return r.typedInto(m)
}

// outside opens the section in the operator's own editor.
func (r *reportScreen) outside(m *Model) tea.Cmd {
	text := app.ReportSection(&r.text, r.section)
	if text == nil || r.data == nil {
		return m.say("The list of evidence fills itself in.")
	}
	e, err := m.work.ws.Editor(*text)
	if err != nil {
		return m.problem(err)
	}
	r.area = nil
	return m.exec(e, func(err error) tea.Msg {
		return then(func(m *Model) tea.Cmd {
			if err != nil {
				return m.problem(err)
			}
			now, cleaned := e.Text()
			if now == *text {
				return nil
			}
			*text = now
			r.typed++
			cmd := r.keep(m)
			if cleaned {
				return tea.Batch(cmd, m.say("Hidden characters were taken out of the text."))
			}
			return cmd
		})
	})
}

// draft asks the agent for a version of its own. The operator can go on writing
// meanwhile.
func (r *reportScreen) draft(m *Model) tea.Cmd {
	if r.drafting {
		return m.say("The agent is still writing.")
	}
	return m.withAI(func(m *Model) tea.Cmd {
		w := m.work
		r.drafting = true
		write := task(m, func(context.Context) (int64, error) { return w.ws.DraftReport(w.ctx) }, func(m *Model, n int64, err error) tea.Cmd {
			if r.drafting = false; err != nil {
				return m.problem(err)
			}
			r.version = n
			return tea.Batch(w.reload(m), m.say("The agent wrote version "+itoa(int(n))+". Press v to read it. Your text is as you left it."))
		})
		return tea.Batch(write, m.say("The agent writes a draft. It sees only what you confirmed, and changes nothing of yours."))
	})
}

// name asks what the report is called and who it is for, one at a time.
func (r *reportScreen) name(m *Model) tea.Cmd {
	title := &prompt{title: "What is the report called?", help: "It stands at the top. Empty means the name of the workspace.", does: "next", size: 80,
		field: newField(m.look, r.text.Title, "Security test of Acme's public systems")}
	title.use = func(m *Model, s string) tea.Cmd {
		r.text.Title, _ = app.PlainText(s)
		m.pop()
		who := &prompt{title: "Who is it for?", help: "The client's name, or empty if it is for you.", does: "done", size: 80, field: newField(m.look, r.text.For, "Acme")}
		who.use = func(m *Model, s string) tea.Cmd {
			r.text.For, _ = app.PlainText(s)
			r.typed++
			m.pop()
			return r.keep(m)
		}
		r.typed++
		m.push(who)
		return r.keep(m)
	}
	m.push(title)
	return nil
}

// takeOut removes a path that was added from the graph.
func (r *reportScreen) takeOut(m *Model) tea.Cmd {
	if len(r.text.Paths) == 0 {
		return m.say("No path is in the report. Add one from the graph.")
	}
	m.push(&pick{title: "Which path do you want to take out?", field: newField(m.look, "", "part of a name"), items: func() (out []hit) {
		for i, p := range r.text.Paths {
			out = append(out, hit{label: p.Text, then: func(m *Model) tea.Cmd {
				r.text.Paths = slices.Delete(slices.Clone(r.text.Paths), i, i+1)
				r.typed++
				return tea.Batch(r.keep(m), m.say("Taken out."))
			}})
		}
		return out
	}})
	return nil
}

func (r *reportScreen) versionAt() int {
	return max(0, slices.IndexFunc(r.data.Versions, func(v app.ReportVersion) bool { return v.Number == r.version }))
}

func (r *reportScreen) versionKey(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "esc" {
		if r.details {
			r.details, r.scroll = false, 0
			return nil
		}
		return r.show(reportWrite)
	}
	if r.data == nil || len(r.data.Versions) == 0 {
		return nil
	}
	v := r.data.Versions[r.versionAt()]
	switch k.String() {
	case "u":
		return r.use(m, v)
	case "enter":
		if m.w < twoPanes {
			r.version, r.details = v.Number, true
		}
		return nil
	case "pgdown", "pgup":
		r.scroll = max(0, scrollBy(k, r.scroll))
		return nil
	}
	if r.details {
		r.scroll = max(0, scrollBy(k, r.scroll))
		return nil
	}
	if at, ok := move(k, r.versionAt(), len(r.data.Versions)); ok {
		r.version, r.scroll = r.data.Versions[at].Number, 0
	}
	return nil
}

// use puts an older version, or the agent's, on the screen to go on with. The
// version itself stays as it is.
func (r *reportScreen) use(m *Model, v app.ReportVersion) tea.Cmd {
	begin := func(m *Model) tea.Cmd {
		if v.By == "you" {
			r.text = v.Text
		} else { // the agent writes only the sections
			for i := range app.ReportSections {
				if to := app.ReportSection(&r.text, i); to != nil {
					*to = *app.ReportSection(&v.Text, i)
				}
			}
		}
		r.typed++
		r.show(reportWrite)
		return tea.Batch(r.keep(m), m.say("This is version "+itoa(int(v.Number))+" now. Change what you like, then save it as yours."))
	}
	if !r.data.Unsaved && !r.unkept() {
		return begin(m)
	}
	return m.ask(question{title: "Replace what you are writing with version " + itoa(int(v.Number)) + "?", help: "Your text is not in a saved version. Press ^S first if you want to keep it.", yes: "Replace it", no: "Keep mine", then: begin})
}

func (r *reportScreen) explain(*Model) explanation { return explainReport }
