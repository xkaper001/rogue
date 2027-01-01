package ui

import (
	"context"
	"slices"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// lessons is the list of lessons, and beside it anything else to learn about.
type lessons struct {
	list    []app.Lesson
	loaded  bool
	explore bool
	at, top int
	free    int // in what can be explored
	open    bool
}

func (m *Model) openLessons() tea.Cmd {
	if m.work == nil {
		return m.say("A lesson needs a target. Open or create a workspace first.")
	}
	s := &lessons{}
	m.screen = s
	return task(m, func(context.Context) ([]app.Lesson, error) { return m.app.Lessons() }, func(m *Model, list []app.Lesson, err error) tea.Cmd {
		if s.list, s.loaded = list, true; err != nil {
			return m.problem(err)
		}
		s.at = max(0, slices.IndexFunc(list, func(l app.Lesson) bool { return !l.Soon }))
		return nil
	})
}

func (s *lessons) typing() bool { return false }

func (s *lessons) chosen() (app.Lesson, bool) {
	if s.at >= len(s.list) {
		return app.Lesson{}, false
	}
	return s.list[s.at], true
}

// topic is something to explore without a lesson.
type topic struct{ target, label, right, words string }

func (s *lessons) topics(m *Model) (out []topic) {
	for _, t := range m.work.snap.Targets {
		if t.State != app.InScope {
			continue
		}
		out = append(out, topic{t.Name, t.Name, t.Kind, explore(t.Name)})
		for _, p := range m.work.snap.Ports {
			if p.Host == t.Name && p.IsOpen() {
				out = append(out, topic{t.Name, "  " + p.Name() + " " + p.Service() + " " + p.Product, "port", explore(app.Where(p) + ", which runs " + p.Service())})
			}
		}
	}
	return out
}

func (s *lessons) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	w := m.work
	switch k.String() {
	case "esc":
		if s.open {
			s.open = false
			return nil
		}
		m.screen = w
		return nil
	case "tab", "shift+tab":
		s.explore, s.open, s.top = !s.explore, false, 0
		return nil
	case "p":
		return m.openLab()
	case "v":
		return m.chooseLevel(w.snap.Level, nil)
	}
	if s.explore {
		list := s.topics(m)
		if at, ok := move(k, s.free, len(list)); ok {
			s.free = at
		} else if k.String() == "enter" && len(list) > 0 {
			return m.teach(list[min(s.free, len(list)-1)])
		}
		return nil
	}
	if at, ok := move(k, s.at, len(s.list)); ok {
		s.at = at
		return nil
	}
	l, ok := s.chosen()
	if !ok {
		return nil
	}
	switch key := k.String(); key {
	case "enter", "r":
		if key == "enter" && m.w < twoPanes && !s.open {
			s.open = true
			return nil
		}
		return m.startLesson(l, key == "r")
	}
	return nil
}

// explore asks the coach to begin with a question, not with a lecture.
func explore(what string) string {
	return "I want to learn on " + what + ". Tell me in a sentence what the case shows about it, then ask me what I would do here, and why."
}

// result is the evidence of an action that ended while the learner explored, if
// nobody talked about it yet.
func (w *work) result() string {
	if w.news == 0 || !w.learns() || !w.asked || w.agent.Busy {
		return ""
	}
	for _, j := range w.snap.Jobs {
		if j.ID == w.news && len(j.Evidence) > 0 {
			return j.Evidence[len(j.Evidence)-1]
		}
	}
	return ""
}

// talkAbout tells the coach of a result. Only the learner does that, because each
// message costs them something.
func (m *Model) talkAbout() tea.Cmd {
	w, target := m.work, m.work.chatOf
	words := "I ran this: " + w.jobName(w.news) + ". The result is " + w.result() + ". Ask me what I notice."
	return m.toAgent(target, func(ctx context.Context) error { return w.ws.Say(ctx, target, words) }, func(m *Model) tea.Cmd {
		w.news = 0
		return w.readChat(m, target)
	})
}

// teach lets the agent coach about something, in Learn mode.
func (m *Model) teach(t topic) tea.Cmd {
	w := m.work
	return m.withAI(func(m *Model) tea.Cmd {
		return m.inLearn(func(m *Model) tea.Cmd {
			return m.toAgent(t.target, func(ctx context.Context) error { return w.ws.Say(ctx, t.target, t.words) }, func(m *Model) tea.Cmd {
				m.screen, w.left = w, "target "+t.target
				w.asked, w.toRight, w.news = true, m.w < threePanes, 0
				return w.readChat(m, t.target)
			})
		})
	})
}

// inLearn goes on in Learn mode, and asks before it changes the mode.
func (m *Model) inLearn(next func(*Model) tea.Cmd) tea.Cmd {
	w := m.work
	if w.learns() {
		return next(m)
	}
	help := "The coach guides you there, and you start every step yourself."
	if w.agent.Busy {
		help += " The agent stops what it does now."
	}
	return m.ask(question{title: "Switch to Learn mode?", help: help, yes: "Switch", no: "Stay in " + w.snap.Mode, then: func(m *Model) tea.Cmd {
		return m.setMode(app.Learn, next)
	}})
}

func (m *Model) startLesson(l app.Lesson, again bool) tea.Cmd {
	w := m.work
	switch {
	case w == nil:
		return m.say("A lesson needs a target. Open or create a workspace first.")
	case l.Soon:
		return m.say("This lesson is still being written.")
	case w.snap.NoLessons != "":
		return m.tell(sentence(w.snap.NoLessons)+".", true)
	}
	now := w.snap.Lesson
	if now != nil && now.ID == l.ID && !now.Over && !again {
		return m.inLearn(func(m *Model) tea.Cmd { return m.toCoach(now.Target) })
	}
	var can []app.Target
	about, _ := w.target()
	for _, t := range w.snap.Targets {
		if app.CanLearn(t) {
			can = append(can, t)
		}
	}
	begin := func(t app.Target) func(*Model) tea.Cmd {
		return func(m *Model) tea.Cmd {
			return m.inLearn(func(m *Model) tea.Cmd {
				return m.change(func(ctx context.Context) error { return w.ws.StartLesson(ctx, l.ID, t, true) }, func(m *Model) tea.Cmd { return m.toCoach(t.Name) })
			})
		}
	}
	switch {
	case len(can) == 0:
		return m.tell("This lesson is about one machine. Add its address in Scope first, or find live hosts in your range.", true)
	case len(can) == 1:
		return begin(can[0])(m)
	case app.CanLearn(about):
		return begin(about)(m)
	}
	p := &menu{title: "Which machine is this lesson about?", since: m.opts.Now()}
	for _, t := range can[:min(8, len(can))] {
		p.items = append(p.items, menuItem{t.Name, "", begin(t)})
	}
	m.push(p)
	return nil
}

// toCoach shows the lesson beside its target.
func (m *Model) toCoach(target string) tea.Cmd {
	w := m.work
	m.screen, w.asked, w.toRight, w.left = w, false, true, "target "+target
	return task(m, func(context.Context) (bool, error) { return m.app.ExamNotice() }, func(m *Model, first bool, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if first {
			m.push(&explanation{title: "Before you begin", kind: "Learn", text: "Some exams and competitions ban help from an AI. Check the rules before you use Rogue there.",
				matters: "Breaking them can cost you the result", next: "Press esc, and the first question is waiting on the right."})
		}
		return nil
	})
}

func (s *lessons) draw(m *Model, w, h int) []string {
	l := m.look
	at := 0
	if s.explore {
		at = 1
	}
	rows := append(m.work.header(m, w), l.tabs(w, "Learn", []string{"Lessons", "Free exploration"}, at, app.LevelName(m.work.snap.Level))...)
	body := h - len(rows) - 2
	keys := []hint{{"enter", "start"}, {"↑↓", "choose"}, {"v", "level"}, {"p", "practice lab"}, {"tab", "explore freely"}}
	if s.explore {
		keys = []hint{{"enter", "teach me this"}, {"↑↓", "choose"}, {"v", "level"}, {"tab", "lessons"}}
		rows = append(rows, l.split(w, body, w/2, false, func(w, h int) []string { return s.drawTopics(m, w, h) }, func(w, _ int) []string {
			return append([]string{""}, wrap("Choose anything you may test, and the agent explains it from what your case shows. It asks questions as well, and you start every step yourself. This needs an AI.", w, l.dim)...)
		})...)
	} else {
		x, _ := s.chosen()
		if now := m.work.snap.Lesson; now != nil && now.ID == x.ID && !now.Over {
			keys[0].does = "continue"
			keys = slices.Insert(keys, 1, hint{"r", "start again"})
		}
		if w < twoPanes && !s.open {
			keys[0].does = "details"
		}
		rows = append(rows, l.split(w, body, w*2/5, s.open, func(w, h int) []string { return s.drawList(m, w, h) }, func(w, _ int) []string { return s.drawOne(m, w) })...)
	}
	return append(rows, l.footer(w, keys, []hint{{"^K", "search"}, {"?", "explain"}, {"esc", "back"}})...)
}

func (s *lessons) drawTopics(m *Model, w, h int) []string {
	l, list := m.look, s.topics(m)
	out := []string{""}
	if len(list) == 0 {
		return append(out, l.dim.Render(" Nothing is in scope yet."))
	}
	at := min(s.free, len(list)-1)
	s.top = window(s.top, at, len(list), h-1)
	for i := s.top; i < min(len(list), s.top+h-1); i++ {
		out = append(out, l.row(w, i == at, []span{{list[i].label, l.plain}}, []span{{list[i].right, l.dim}}))
	}
	return out
}

func (s *lessons) state(m *Model, x app.Lesson) span {
	l := m.look
	now := m.work.snap.Lesson
	switch {
	case x.Soon:
		return span{"coming later", l.dim}
	case now != nil && now.ID == x.ID && !now.Over:
		return span{"step " + itoa(now.Step) + " of " + itoa(now.Of), l.info}
	case x.State != "":
		return span{x.State, l.good}
	}
	return span{itoa(x.Minutes) + " min", l.dim}
}

func (s *lessons) drawList(m *Model, w, h int) []string {
	l := m.look
	out := []string{""}
	if !s.loaded {
		return append(out, l.dim.Render(" Reading the lessons…"))
	}
	each := 2
	if h < 2*len(s.list)+1 {
		each = 1
	}
	room := max(1, (h-1)/each)
	s.top = window(s.top, s.at, len(s.list), room)
	for i := s.top; i < min(len(s.list), s.top+room); i++ {
		x := s.list[i]
		st := l.plain
		if x.Soon {
			st = l.dim
		}
		number := itoa(i + 1)
		out = append(out, l.row(w, i == s.at, []span{{spaces(2-len(number)) + number + "  ", l.dim}, {x.Title, st}}, []span{s.state(m, x)}))
		if each == 2 {
			out = append(out, l.under(w, i == s.at, "    "+x.About))
		}
	}
	return out
}

func (s *lessons) drawOne(m *Model, w int) []string {
	l := m.look
	x, ok := s.chosen()
	if !ok {
		return nil
	}
	out := []string{"", l.bold.Render(x.Title)}
	add := func(rows ...string) { out = append(out, rows...) }
	if x.Soon {
		add(wrap(sentence(x.About)+".", w, l.plain)...)
		add("")
		return append(out, wrap("This lesson is still being written.", w, l.dim)...)
	}
	add(wrap(x.Summary, w, l.plain)...)
	add("", l.dim.Render("You’ll practise"))
	for _, k := range x.Skills {
		add("  " + k)
	}
	add("", l.fact(w, "Time", span{"about " + itoa(x.Minutes) + " minutes", l.plain}))
	where := m.work.snap.Name
	if now := m.work.snap.Lesson; now != nil && now.ID == x.ID && !now.Over {
		where += ", " + now.Target
	} else if t, ok := m.work.target(); ok && app.CanLearn(t) {
		where += ", " + t.Name
	}
	add(l.fact(w, "Where", span{where, l.plain}))
	if why := m.work.snap.NoLessons; why != "" {
		add("")
		add(wrap(sentence(why)+".", w, l.attention)...)
	}
	return out
}

func (s *lessons) explain(*Model) explanation {
	return explanation{title: "Lessons", kind: "Learn", text: "A lesson uses a real target that you may test. It asks one question at a time, and goes on when your case shows that a step is done.",
		matters: "A lesson never loosens a safety rule", next: "Choose one and press enter. You can stop at any time and go on later."}
}
