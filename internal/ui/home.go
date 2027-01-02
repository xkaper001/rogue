package ui

import (
	"context"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// home lists the workspaces.
type home struct {
	loaded   bool
	list     []app.Listed
	at, top  int
	archived bool // show the archived ones instead
	hidden   bool // there are archived ones
}

func (m *Model) goHome() tea.Cmd {
	return m.leave("Closing…", func(m *Model) tea.Cmd {
		h := &home{}
		m.screen = h
		return tea.Batch(h.load(m), m.leftBehind(nothing))
	})
}

func (h *home) load(m *Model) tea.Cmd {
	return task(m, func(context.Context) ([]app.Listed, error) { return m.app.List() }, func(m *Model, list []app.Listed, err error) tea.Cmd {
		h.loaded, h.hidden, h.list = true, false, nil
		for _, l := range list {
			h.hidden = h.hidden || l.Archived
			if l.Archived == h.archived {
				h.list = append(h.list, l)
			}
		}
		h.at = max(0, min(h.at, len(h.list)-1))
		if err != nil {
			return m.problem(err)
		}
		return nil
	})
}

func (h *home) typing() bool { return false }

func (h *home) chosen() (app.Listed, bool) {
	if h.at >= len(h.list) {
		return app.Listed{}, false
	}
	return h.list[h.at], true
}

func (h *home) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	if at, ok := move(k, h.at, len(h.list)); ok {
		h.at = at
		return nil
	}
	l, ok := h.chosen()
	switch k.String() {
	case "n":
		return m.newWorkspace(app.NewDraft())
	case "o":
		return m.openFolder()
	case "p":
		return m.openLab()
	case "s":
		return m.openSettings(hostsPage)
	case "enter":
		if !ok {
			return nil
		}
		if l.Draft == "" {
			return m.open(l.Folder)
		}
		return task(m, func(context.Context) (*app.Draft, error) { return m.app.LoadDraft(l.Draft) }, func(m *Model, d *app.Draft, err error) tea.Cmd {
			if err != nil {
				return m.problem(err)
			}
			return m.newWorkspace(d)
		})
	case "a":
		if !ok {
			return nil
		}
		if l.Draft != "" {
			return m.ask(question{title: "Delete the answers for " + l.Name + "?", help: "This workspace was never created, so nothing else is lost.", yes: "Delete", no: "Keep",
				then: func(m *Model) tea.Cmd {
					return do(m, func(context.Context) error { return m.app.DropDraft(l.Draft) }, h.load)
				}})
		}
		text := l.Name + " is archived. Press v to see archived workspaces."
		if h.archived {
			text = l.Name + " is back in the list."
		}
		return do(m, func(context.Context) error { return m.app.Archive(l.Folder, !h.archived) }, func(m *Model) tea.Cmd {
			return tea.Batch(h.load(m), m.say(text))
		})
	case "v":
		h.archived, h.at = !h.archived, 0
		return h.load(m)
	case "esc":
		if h.archived {
			h.archived, h.at = false, 0
			return h.load(m)
		}
	}
	return nil
}

func (h *home) draw(m *Model, w, height int) []string {
	l := m.look
	listW := min(86, w-4)
	var rows []string
	art := l.brand(w >= 80 && height >= 30 && !m.bare())
	if height >= 24 || w < 80 {
		rows = append(center(art, w), "", "")
	}
	in := (w - listW) / 2
	put := func(lines ...string) { rows = append(rows, inset(lines, in)...) }
	// What Rogue is for stands under the brand, where it takes no room from the list.
	list := max(2, min(6, len(h.list)))
	if height >= 36 {
		list = max(2, 2*list-1)
	}
	closing := l.todo("no target is contacted until you say so. ", "press n for a new workspace.", listW-3)
	roomy := h.loaded && len(rows) > 0 && len(rows)+4+3+list+2+len(closing) <= height-2
	if roomy {
		rows = append(rows[:len(rows)-1], center(l.about(w-4), w)...)
		rows = append(rows, "", "")
	}
	views := []tab{{"Recent", !h.archived}}
	if h.hidden || h.archived {
		views = append(views, tab{"Archived", h.archived})
	}
	names, lines := l.tabRow(views)
	put("   "+clip(listW-3, names), "   "+clip(listW-3, lines))
	switch {
	case !h.loaded:
		put("", "   "+l.dim.Render("Reading your workspaces…"))
	case len(h.list) == 0 && h.archived:
		put("", "   "+l.dim.Render("Nothing is archived."))
	case len(h.list) == 0:
		put("", "   "+l.bold.Render("No workspaces yet"), "   "+l.dim.Render("Create one, open a folder, or start the practice lab."))
	default:
		put("")
		gap := height >= 36 // the design leaves a line between them
		room := height - 2 - len(rows) - 2
		if gap {
			room = (room + 1) / 2
		}
		room = min(max(1, room), 6)
		h.top = window(h.top, h.at, len(h.list), room)
		for i := h.top; i < min(len(h.list), h.top+room); i++ {
			put(h.line(m, i, listW))
			if gap && i+1 < h.top+room {
				put("")
			}
		}
		if more := len(h.list) - room; more > 0 {
			put("   " + l.dim.Render(itoa(h.at+1)+" of "+itoa(len(h.list))))
		}
	}
	if roomy && !h.archived {
		put("")
		put(inset(closing, 3)...)
	}
	body := block(rows, w, len(rows))
	above := max(0, (height-2-len(rows))*2/5)
	out := append(block(nil, w, above), body...)
	left := []hint{{"n", "new workspace"}, {"o", "open folder"}}
	if h.loaded && len(h.list) == 0 && !h.archived {
		left = append(left, hint{"p", "practice lab"})
	}
	if x, ok := h.chosen(); ok {
		does := "archive"
		if x.Draft != "" {
			does = "delete"
		} else if h.archived {
			does = "bring back"
		}
		first := hint{"enter", "open"}
		if x.Draft != "" {
			first.does = "finish"
		}
		left = append([]hint{first}, append(left, hint{"a", does})...)
	}
	if h.archived {
		left = append(left, hint{"v", "workspaces"})
	} else if h.hidden {
		left = append(left, hint{"v", "archived"})
	}
	left = append(left, hint{"s", "settings"})
	return append(block(out, w, height-2), l.footer(w, left, []hint{{"^K", "search"}, {"^C", "quit"}})...)
}

func (h *home) line(m *Model, i, w int) string {
	l, x := m.look, h.list[i]
	status := span{"", l.dim}
	if x.Draft != "" {
		status = span{"Finish setting up", l.attention}
	} else if x.Review > 0 {
		status = span{itoa(x.Review) + " to review", l.attention}
	}
	used := span{ago(x.Used, m.opts.Now()), l.dim}
	name := max(12, (w-4)*5/9)
	left := cells(w-4-16, []column{{name}, {0}}, span{x.Name, l.plain}, status)
	return l.row(w, i == h.at, left, []span{used})
}

func center(rows []string, w int) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = strings.Repeat(" ", max(0, (w-cellWidth(r))/2)) + r
	}
	return out
}

// prompt asks for one line of text in a popup.
type prompt struct {
	title, help, does string
	field             *field
	err               string
	use               func(*Model, string) tea.Cmd
	size              int
}

func (p *prompt) typing() bool { return true }
func (p *prompt) width() int   { return max(66, p.size) }

func (p *prompt) paste(m *Model, s string) tea.Cmd { p.field.paste(s); return m.suggest(p.field) }

func (p *prompt) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		m.pop()
	case "enter":
		return p.use(m, p.field.value())
	default:
		p.err = ""
		return m.typed(p.field, k)
	}
	return nil
}

func (p *prompt) draw(m *Model, w int) []string {
	l := m.look
	rows := append([]string{l.bold.Render(p.title)}, p.field.box(l, w, true)...)
	keys := []hint{{"enter", p.does}}
	if p.field.paths != nil {
		rows, keys = append(rows, p.field.names(l, w, pathLines)...), append(keys, hint{"tab", "complete"})
	}
	if p.err != "" {
		rows = append(rows, wrap(p.err, w, l.danger)...)
	} else if p.help != "" {
		rows = append(rows, wrap(p.help, w, l.dim)...)
	}
	return append(rows, "", l.hints(w, keys, []hint{{"esc", "close"}}))
}

func (m *Model) openFolder() tea.Cmd {
	p := &prompt{title: "Which folder holds the workspace?", help: "Type its path, or drop the folder on this window.", does: "open", field: newField(m.look, "", "~/clients/acme").forPath(app.PathToFolder)}
	p.use = func(m *Model, s string) tea.Cmd {
		dir, err := app.FolderPath(s)
		if err != nil {
			p.err = sentence(err.Error())
			return nil
		}
		m.pop()
		return m.open(dir)
	}
	m.push(p)
	return nil
}
