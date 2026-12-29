package ui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// search finds anything in the case, and every command.
type search struct {
	field *field
	at    int
	top   int
	asked int
	found []string // evidence whose content holds the words
}

type hit struct {
	group, label, kind string
	then               func(*Model) tea.Cmd
}

func (m *Model) openSearch() tea.Cmd {
	m.push(&search{field: newField(m.look, "", "a host, a port, a finding or something to do")})
	return nil
}

func (s *search) typing() bool { return true }
func (s *search) width() int   { return 90 }

func (s *search) paste(m *Model, text string) tea.Cmd {
	s.field.paste(text)
	return s.look(m)
}

// look searches the saved results, which takes a moment.
func (s *search) look(m *Model) tea.Cmd {
	s.at, s.top, s.found = 0, 0, nil
	s.asked++
	mine, text := s.asked, s.field.value()
	if m.work == nil || len(text) < 2 {
		return nil
	}
	ws := m.work.ws
	return task(m, func(ctx context.Context) ([]string, error) { return ws.Search(ctx, text) }, func(m *Model, found []string, err error) tea.Cmd {
		if mine != s.asked {
			return nil
		}
		if err != nil {
			return m.problem(err)
		}
		s.found = found
		return nil
	})
}

func (s *search) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	hits := s.hits(m)
	switch k.String() {
	case "esc", "ctrl+k":
		m.pop()
		return nil
	case "up", "down", "pgup", "pgdown":
		s.at, _ = move(k, s.at, len(hits))
		return nil
	case "enter":
		if s.at >= len(hits) {
			return nil
		}
		m.pop()
		return hits[s.at].then(m)
	}
	before := s.field.value()
	s.field.key(k)
	if s.field.value() != before {
		return s.look(m)
	}
	return nil
}

func (s *search) hits(m *Model) []hit {
	words := strings.Fields(strings.ToLower(s.field.value()))
	match := func(texts ...string) bool {
		all := strings.ToLower(strings.Join(texts, " "))
		for _, w := range words {
			if !strings.Contains(all, w) {
				return false
			}
		}
		return true
	}
	var out []hit
	if w := m.work; w != nil && len(words) > 0 {
		out = w.find(match, s.found)
	}
	var exact, others []hit // Report comes before Report answers
	for _, c := range m.commands() {
		if c.group = "Do"; strings.EqualFold(c.label, strings.Join(words, " ")) {
			exact = append(exact, c)
		} else if match(c.label, c.kind) {
			others = append(others, c)
		}
	}
	return slices.Concat(out, exact, others)
}

func (w *work) find(match func(...string) bool, contents []string) (out []hit) {
	add := func(label, kind string, then func(*Model) tea.Cmd) {
		out = append(out, hit{"Case", label, kind, then})
	}
	show := func(target, port string) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd {
			w.filter.clear()
			w.left, w.inCentre = "target "+target, port != ""
			if port != "" {
				w.row[w.left] = port
			}
			m.screen = w
			return w.excerpt(m)
		}
	}
	for _, t := range w.snap.Targets {
		if match(t.Name) {
			add(t.Name, t.State, show(t.Name, ""))
		}
	}
	for _, p := range w.snap.Ports {
		if match(p.Name(), p.Service(), p.Product, p.Host) {
			add(strings.TrimSpace(p.Name()+" "+p.Service()+" "+p.Product), p.Host, show(p.Host, p.Name()))
		}
	}
	for _, f := range w.snap.Findings {
		if match(f.ID, f.Title, f.Summary, f.Where()) {
			add(f.ID+" "+f.Title, "finding", func(m *Model) tea.Cmd {
				m.screen = &findings{chosen: f.Number, discarded: f.Discarded}
				return nil
			})
		}
	}
	listed := map[string]bool{}
	for _, e := range w.snap.Evidence {
		if match(e.ID, e.Title, e.About, e.Command) {
			listed[e.ID] = true
			add(e.ID+" "+e.Title, "evidence", func(m *Model) tea.Cmd { return m.showEvidence(e.Number) })
		}
	}
	for _, id := range contents {
		for _, e := range w.snap.Evidence {
			if e.ID == id && !listed[id] {
				add(e.ID+" "+e.Title, "in the evidence", func(m *Model) tea.Cmd { return m.showEvidence(e.Number) })
			}
		}
	}
	return out
}

// commands lists everything that can be done from here.
func (m *Model) commands() (out []hit) {
	add := func(label, kind string, then func(*Model) tea.Cmd) { out = append(out, hit{"", label, kind, then}) }
	goTo := func(s func() screen) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd { m.screen = s(); return nil }
	}
	if w := m.work; w != nil {
		add("Run an action on the selection", "action", w.runMenu)
		add("Write my own command", "action", func(m *Model) tea.Cmd { return m.runCommand("") })
		add("New finding", "action", func(m *Model) tea.Cmd { return m.newFinding(w.about()) })
		if m.screen == screen(w) {
			add("Ask about the selection", "agent", (*Model).askAgent)
		}
		add("Give the agent a goal", "agent", (*Model).giveGoal)
		if w.snap.Scope.Lab {
			add("Get the flag", "agent", (*Model).getFlag)
		}
		add("Lessons", "learn", func(m *Model) tea.Cmd { return m.openLessons() })
		add("Change mode", w.snap.Mode, (*Model).chooseMode)
		add("Chat about the whole engagement", "agent", func(m *Model) tea.Cmd { return m.openChat("") })
		if c, ok := m.screen.(*chat); ok {
			add("Delete this chat", "agent", c.delete)
		}
		for _, name := range app.Styles {
			add(name+" answers", "agent", func(m *Model) tea.Cmd { return m.setStyle(name) })
		}
		add("Import a scan", "action", (*Model).importScan)
		add("Targets", "screen", goTo(func() screen { return w }))
		add("Findings", "screen", goTo(func() screen { return &findings{} }))
		add("Evidence", "screen", func(m *Model) tea.Cmd { return m.showEvidence(0) })
		add("Timeline", "screen", (*Model).showTimeline)
		add("Graph", "screen", (*Model).showGraph)
		add("Checklist", "screen", (*Model).showChecklist)
		add("Report", "screen", (*Model).showReport)
		add("Write a note", "action", (*Model).writeNote)
		add("Scope", "screen", goTo(func() screen { return &scopeEditor{} }))
		if v := w.snap.VPN; v == nil {
			add("Add a VPN", "action", (*Model).addVPN)
		} else {
			add("VPN", "screen", (*Model).openVPN)
			if st := w.ws.VPNNow(); !st.Up && !st.Trying {
				add("Connect the VPN", "action", func(m *Model) tea.Cmd { return m.connectVPN(nil) })
			}
		}
		add("Jobs", "screen", goTo(func() screen { return &jobs{} }))
		if h := w.ws.Host(); h.Remote && !w.ws.Ready() {
			add("Connect to "+h.Name, "tools host", func(m *Model) tea.Cmd {
				return m.prepare("", func(m *Model) tea.Cmd { return m.say("Connected to " + h.Name + ".") })
			})
		}
		add("Close this workspace", "home", func(m *Model) tea.Cmd {
			if w.busy() {
				q := m.leaving("close")
				q.then = (*Model).goHome
				return m.ask(q)
			}
			return m.goHome()
		})
	} else if _, ok := m.screen.(*home); ok {
		add("New workspace", "action", func(m *Model) tea.Cmd { return m.newWorkspace(app.NewDraft()) })
		add("Open a folder", "action", (*Model).openFolder)
	}
	for _, t := range Themes {
		add("Theme "+t.Name, "appearance", func(m *Model) tea.Cmd {
			m.setTheme(t.Name)
			return do(m, func(context.Context) error { return m.app.SetTheme(t.Name) }, nil)
		})
	}
	if _, ok := m.screen.(*labScreen); !ok && m.first == nil {
		add("Practice lab", "learn", (*Model).openLab)
	}
	add("General", "settings", func(m *Model) tea.Cmd { return m.openSettings(generalPage) })
	add("Appearance", "settings", func(m *Model) tea.Cmd { return m.openSettings(lookPage) })
	for _, c := range []struct {
		page, at int
		label    string
	}{{generalPage, 0, "Open to"}, {generalPage, 1, "New workspaces start in"}, {generalPage, 2, "Workspaces folder"}, {generalPage, 3, "Mouse"}, {generalPage, 4, "Key hints"}, {generalPage, 5, "Editor for long text"},
		{lookPage, 0, "Movement"}, {lookPage, 1, "Skull and other symbols"}, {lookPage, 2, "Spacing"}, {awayPage, longestLine, "Longest run"}, {awayPage, budgetLine, "AI budget per job"}, {awayPage, stopLine, "Stop scans when disconnected"}} {
		add(c.label, "setting", func(m *Model) tea.Cmd {
			cmd := m.openSettings(c.page)
			m.screen.(*settings).at = c.at
			return cmd
		})
	}
	add("AI providers", "settings", func(m *Model) tea.Cmd { return m.openSettings(aiPage) })
	add("Tools hosts", "settings", func(m *Model) tea.Cmd { return m.openSettings(hostsPage) })
	add("While I’m away", "settings", func(m *Model) tea.Cmd { return m.openSettings(awayPage) })
	add("Privacy", "settings", func(m *Model) tea.Cmd { return m.openSettings(privacyPage) })
	add("Skills", "settings", func(m *Model) tea.Cmd { return m.openSettings(skillsPage) })
	add("MCP servers", "settings", func(m *Model) tea.Cmd { return m.openSettings(serversPage) })
	add("Learning", "settings", func(m *Model) tea.Cmd { return m.openSettings(learningPage) })
	add("Quit", "rogue", (*Model).askQuit)
	return out
}

func (s *search) draw(m *Model, w int) []string {
	l, hits := m.look, s.hits(m)
	s.at = max(0, min(s.at, len(hits)-1))
	out := append([]string{l.key.Render("Search or run a command")}, s.field.box(l, w, true)...)
	room := max(4, min(14, m.h-16))
	s.top = window(s.top, s.at, len(hits), room)
	group := ""
	for i := s.top; i < min(len(hits), s.top+room); i++ {
		if h := hits[i]; h.group != group {
			group = h.group
			out = append(out, l.dim.Render(group))
		}
		out = append(out, l.row(w, i == s.at, []span{{hits[i].label, l.plain}}, []span{{hits[i].kind, l.dim}}))
	}
	switch {
	case len(hits) == 0:
		out = append(out, l.bold.Render("Nothing matches"), l.dim.Render("Check the spelling, or try a shorter word."))
	case len(hits) > room:
		out = append(out, l.dim.Render("   "+itoa(s.at+1)+" of "+itoa(len(hits))))
	}
	return append(out, l.rule(w), l.hints(w, []hint{{"enter", "open"}, {"↑↓", "choose"}}, []hint{{"esc", "close"}}))
}
