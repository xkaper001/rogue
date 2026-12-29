package ui

import (
	"context"
	"errors"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// choice is a line of a settings page that can be changed.
type choice struct {
	part, label, value, help string // a new part has a title over it
	change                   func(*Model) tea.Cmd
}

// drawChoices draws them in at most room lines. A small window explains only the
// chosen one.
func (l look) drawChoices(list []choice, at, w, room int) []string {
	parts := 0
	for _, c := range list {
		if c.part != "" {
			parts++
		}
	}
	all := 2*(len(list)+parts) <= room
	var out []string
	for i, c := range list {
		if c.part != "" {
			if all {
				out = append(out, "")
			}
			out = append(out, l.bold.Render(c.part))
		}
		value := cutFront(c.value, w-cellWidth(c.label)-6) // the mark, both edges and a gap
		out = append(out, l.row(w, i == at, []span{{c.label, l.plain}}, []span{{value, l.good}}))
		if all || i == at {
			out = append(out, l.under(w, i == at, c.help))
		}
	}
	return out
}

// general is what the pages General and Appearance show, besides m.prefs.
type general struct {
	mode, folder, editor string
	fixed                bool // the environment names the folder
}

func (g *general) load(m *Model) tea.Cmd {
	return task(m, func(context.Context) (general, error) {
		var now general
		var err error
		now.mode = m.app.StartMode()
		now.folder, now.fixed, err = m.app.WorkspacesFolder()
		now.editor, _ = m.app.EditorCommand()
		return now, err
	}, func(m *Model, now general, err error) tea.Cmd {
		if *g = now; err != nil {
			return m.problem(err)
		}
		return nil
	})
}

// loadPrefs reads the choices about the program itself, for every screen.
func (m *Model) loadPrefs(next func(*Model) tea.Cmd) tea.Cmd {
	return task(m, func(context.Context) (app.Preferences, error) { return m.app.Preferences() }, func(m *Model, p app.Preferences, err error) tea.Cmd {
		m.prefs = p
		if m.useSizes(p); err != nil {
			return tea.Batch(m.problem(err), next(m))
		}
		return next(m)
	})
}

// prefer saves a change, and shows it at once.
func (m *Model) prefer(change func(*app.Preferences)) tea.Cmd {
	return do(m, func(context.Context) error { return m.app.SetPreferences(change) }, func(m *Model) tea.Cmd { return m.loadPrefs(nothing) })
}

// Movement and symbols can also be off for one start, by the environment.
func (m *Model) still() bool { return m.opts.NoAnim || m.prefs.Still }
func (m *Model) bare() bool  { return m.opts.NoEmoji || m.prefs.Plain }

func (g *general) choices(m *Model) []choice {
	p := m.prefs
	open, folder, editor := "Home", g.folder, g.editor
	if p.OpenLast {
		open = "your last workspace"
	}
	help := "Only for new ones. Nothing moves"
	if g.fixed {
		help = "ROGUE_WORKSPACES says so, for as long as it is set"
	}
	if editor == "" {
		editor = "none"
	}
	return []choice{
		{"Starting up", "Open to", open, "Home lists your workspaces. Or go straight to the last one", func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.OpenLast = !p.OpenLast })
		}},
		{"", "New workspaces start in", g.mode, "You can switch modes at any time", g.chooseMode},
		{"", "Workspaces folder", folder, help, g.chooseFolder},
		{"Getting around", "Mouse", onOff(!p.NoMouse), "The wheel scrolls. When off, your terminal selects text as usual", func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.NoMouse = !p.NoMouse })
		}},
		{"", "Key hints along the bottom", onOff(!p.NoHints), "Press ? twice to see every key", func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.NoHints = !p.NoHints })
		}},
		{"", "Editor for long text", editor, "Opens a section of a report, with ^O", g.chooseEditor},
	}
}

func (g *general) chooseMode(m *Model) tea.Cmd {
	p := &menu{title: "New workspaces start in", help: "The ones you have keep their mode.", since: m.opts.Now()}
	for i, o := range firstModes {
		if o.value == g.mode {
			p.at = i
		}
		p.items = append(p.items, menuItem{o.right, o.help, func(m *Model) tea.Cmd {
			if on, _ := m.app.Options.Gateway(); o.value == app.Autonomous && !on {
				return m.problem(errNotAlone)
			}
			return do(m, func(context.Context) error { return m.app.SetStartMode(o.value) }, g.load)
		}})
	}
	m.push(p)
	return nil
}

var errNotAlone = errors.New("nothing works alone without Rogue’s firewall, and that needs Linux. Choose another one now, and switch once your tools run there")

func (g *general) chooseFolder(m *Model) tea.Cmd {
	if g.fixed {
		return m.say("ROGUE_WORKSPACES names the folder. Unset it to choose one here.")
	}
	return m.askText(prompt{title: "Where should new workspaces go?", help: "Rogue makes the folder if it is not there. Leave it empty for the usual one.", does: "save",
		field: newField(m.look, g.folder, "~/Rogue/Workspaces").forPath(app.PathToFolder)}, m.app.SetWorkspacesFolder, g.load)
}

func (g *general) chooseEditor(m *Model) tea.Cmd {
	return m.askText(prompt{title: "Which editor should open long text?", help: "Type how you start it, such as nano or code --wait. Leave it empty to use what VISUAL or EDITOR says.", does: "save",
		field: newField(m.look, m.prefs.Editor, "nano").forPath(app.PathInCommand)}, m.app.SetEditor, g.load)
}

// askText asks for one text and keeps asking until it can be saved.
func (m *Model) askText(q prompt, save func(string) error, next func(*Model) tea.Cmd) tea.Cmd {
	p := &q
	p.use = func(m *Model, text string) tea.Cmd {
		return task(m, func(context.Context) (struct{}, error) { return struct{}{}, save(text) }, func(m *Model, _ struct{}, err error) tea.Cmd {
			if err != nil {
				p.err = sentence(err.Error())
				return nil
			}
			m.pop()
			return tea.Batch(m.loadPrefs(next), m.say("Saved."))
		})
	}
	m.push(p)
	return nil
}

func lookChoices(m *Model) []choice {
	p := m.prefs
	spacing, forced := "comfortable", func(off bool, name, help string) string {
		if off {
			return name + " switches it off for this start"
		}
		return help
	}
	if p.Compact {
		spacing = "compact"
	}
	return []choice{
		{"Comfort", "Movement", onOff(!m.still()), forced(m.opts.NoAnim, "ROGUE_NO_ANIM", "The mark that turns while something works"), func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.Still = !p.Still })
		}},
		{"", "Skull and other symbols", onOff(!m.bare()), forced(m.opts.NoEmoji, "ROGUE_NO_EMOJI", "Turn off if they look broken in your terminal"), func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.Plain = !p.Plain })
		}},
		{"", "Spacing", spacing, "Compact leaves out lines, so that more fits", func(m *Model) tea.Cmd {
			return m.prefer(func(p *app.Preferences) { p.Compact = !p.Compact })
		}},
	}
}

func (m *Model) drawPreview(w int) []string {
	l := m.look
	out := []string{"", l.bold.Render("Preview"), ""}
	head := l.header(w, !m.bare(), []span{{"acme-external", l.bold}}, []span{{"Assist", l.plain}})
	if out = append(out, "  "+head[0][2:]); !m.prefs.Compact {
		out = append(out, head[1])
	}
	out = append(out, l.row(w, true, []span{{"● ", l.good}, {"10.0.0.5", l.plain}}, []span{{"in scope", l.good}}),
		l.row(w, false, []span{{"◌ ", l.attention}, {"10.0.0.8", l.plain}}, []span{{"needs review", l.attention}}),
		" "+m.look.info.Render(m.spinner())+" Service scan on 10.0.0.5", "")
	return append(out, wrap("Colours never carry meaning alone. Every status also has a symbol or a word.", w, l.dim)...)
}
