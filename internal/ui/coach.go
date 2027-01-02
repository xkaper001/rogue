package ui

import (
	"context"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// coach is the pane on the right in Learn mode.
type coach struct {
	step    string // that the rest belongs to
	noting  bool
	at      int // in the choices
	field   *field
	scroll  int // from the top, or -1 for the end
	page    int
	waits   bool   // for the AI
	command string // of the action that the step offers
}

func (w *work) learns() bool { return w.snap.Mode == app.Learn }

// coaches reports whether the pane shows the lesson, and not the agent.
func (w *work) coaches() bool { return w.learns() && !w.asked }

// coachField is where the learner writes, or nil if there is nothing to write.
func (w *work) coachField() *field {
	l := w.snap.Lesson
	if !w.toRight || !w.coaches() || l == nil || l.Over || len(l.Choices) > 0 || l.Waits != "" && !l.NeedNote {
		return nil
	}
	return w.coach.field
}

// follow keeps the pane and the selection with the lesson.
func (w *work) follow(m *Model) tea.Cmd {
	l := w.snap.Lesson
	if l == nil {
		w.coach = coach{}
		return nil
	}
	c, step := &w.coach, l.ID+"/"+l.StepID
	noting := l.NeedNote && len(l.Choices) == 0
	if c.step == step && c.noting == noting {
		if l.Talk > 0 || l.Hints > 0 {
			c.at = max(0, min(c.at, len(l.Choices)-1))
		}
		return nil
	}
	same := c.step == step
	*c = coach{step: step, noting: noting, field: newField(m.look, "", "Your own words")}
	if noting && l.Waits != "" {
		c.field.set(l.Draft)
	}
	if same || !w.learns() {
		return nil
	}
	if l.Port != "" {
		w.left, w.inCentre = "target "+l.Target, true
		w.row[w.left] = l.Port
	}
	kind, fields := l.Fields()
	if kind == "" {
		return w.excerpt(m)
	}
	return tea.Batch(w.excerpt(m), task(m, func(ctx context.Context) (app.Check, error) { return w.ws.Check(ctx, kind, fields, "") }, func(_ *Model, k app.Check, _ error) tea.Cmd {
		if w.coach.step == step {
			w.coach.command = k.Command // the menu says why if there is none
		}
		return nil
	}))
}

// study does something in the lesson and shows what came of it.
func (m *Model) study(f func(context.Context) error) tea.Cmd {
	w := m.work
	w.coach.scroll = -1
	return m.change(f, nil)
}

func (w *work) coachKey(m *Model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	c, l, key := &w.coach, w.snap.Lesson, k.String()
	switch key {
	case "esc":
		w.toRight = false
		return nil, true
	case "pgup", "pgdown":
		c.scroll = max(0, scrollBy(k, c.scroll))
		return nil, true
	}
	if l == nil || l.Over {
		if key != "enter" {
			_, moves := move(k, 0, 1)
			return nil, moves
		}
		if l != nil && l.Harder != "" {
			return m.offerLevel(l.Harder), true
		}
		return m.openLessons(), true
	}
	if c.waits {
		return nil, true
	}
	switch key {
	case "ctrl+g":
		return m.study(w.ws.Hint), true
	case "ctrl+o":
		return m.study(w.ws.ShowMe), true
	case "ctrl+n":
		return m.study(w.ws.SkipStep), true
	}
	if at, ok := move(k, c.at, len(l.Choices)); ok && len(l.Choices) > 0 {
		c.at = at
		return nil, true
	}
	if key == "enter" {
		switch {
		case len(l.Choices) > 0:
			step, at := l.StepID, c.at
			return m.study(func(ctx context.Context) error { return w.ws.Choose(ctx, step, at) }), true
		case w.coachField() != nil:
			return w.write(m), true
		case l.Action != nil:
			return w.runOffer(m), true
		}
		return m.say("Go to the target and press r to choose an action."), true
	}
	if f := w.coachField(); f != nil {
		f.key(k)
		return nil, true
	}
	_, moves := move(k, 0, 1)
	return nil, moves
}

// write sends what the learner wrote, as an answer or as a note.
func (w *work) write(m *Model) tea.Cmd {
	c, text := &w.coach, w.coach.field.value()
	if text == "" {
		return nil
	}
	if w.snap.Lesson.NeedNote {
		return m.study(func(ctx context.Context) error { _, err := w.ws.SaveNote(ctx, text); return err })
	}
	c.waits, c.scroll = true, -1
	return task(m, func(ctx context.Context) (struct{}, error) { return struct{}{}, w.ws.AnswerCoach(ctx, text) }, func(m *Model, _ struct{}, err error) tea.Cmd {
		if w.coach.waits = false; err != nil {
			return tea.Batch(m.problem(err), w.reload(m))
		}
		w.coach.field.set("")
		return w.reload(m)
	})
}

// runOffer opens the menu at the action of the step. The learner starts it there.
func (w *work) runOffer(m *Model) tea.Cmd {
	kind, fields := w.snap.Lesson.Fields()
	for _, t := range w.snap.Targets {
		if t.Name == w.snap.Lesson.Target {
			return m.beforeRun(func(m *Model) tea.Cmd { return m.runOn(t, app.Port{}, kind, fields) })
		}
	}
	return m.tell("The target of this lesson is not in the list any more.", true)
}

func (w *work) coachKeys() []hint {
	l := w.snap.Lesson
	switch {
	case l == nil:
		return []hint{{"enter", "choose a lesson"}, {"a", "ask"}, {"esc", "use the app"}}
	case l.Over:
		does := "choose a lesson"
		if l.Harder != "" {
			does = "change the level"
		}
		return []hint{{"enter", does}, {"l", "lessons"}, {"a", "ask"}, {"esc", "use the app"}}
	}
	does := "send"
	switch {
	case len(l.Choices) > 0:
		does = "answer"
	case l.NeedNote:
		does = "save the note"
	case l.Waits != "" && l.Action != nil:
		does = "look at the command"
	case l.Waits != "":
		does = "go on"
	}
	next := "hint " + itoa(min(app.Hints, l.Hints+1)) + " of " + itoa(app.Hints)
	return []hint{{"enter", does}, {"^G", next}, {"^O", "show me"}, {"^N", "skip"}, {"esc", "use the app"}}
}

// drawCoach draws the lesson. The question stays at the bottom, and what comes
// before it scrolls.
func (w *work) drawCoach(m *Model, width, height int) []string {
	l, x, in := m.look, w.snap.Lesson, width-2
	title := l.bold
	if w.toRight {
		title = l.key
	}
	if x == nil {
		out := []string{"", l.label("Learn"), ""}
		if why := w.snap.NoLessons; why != "" {
			out = append(out, wrap("No lessons here", in, l.bold)...)
			out = append(out, wrap(sentence(why)+".", in, l.plain)...)
			out = append(append(out, ""), l.help("You can still ask about everything you see. Press a.", in)...)
			return inset(block(out, in, height), 1)
		}
		out = append(out, wrap("A lesson guides you through a real target, one question at a time. You start every step yourself.", in, l.plain)...)
		out = append(append(out, ""), l.keys(in, []hint{{"l", "choose a lesson"}}), "  "+l.hints(in-2, []hint{{"a", "ask about anything"}}, nil))
		return inset(block(out, in, height), 1)
	}
	where := "step " + itoa(x.Step) + " of " + itoa(x.Of)
	if x.Over {
		where = "finished"
	}
	head := []string{"", ends(in, nil, []span{{x.Title, title}}, []span{{where, l.dim}}), ""}
	foot := w.coachFoot(m, in)
	room := max(1, height-len(head)-len(foot))
	body := w.coachBody(m, in)
	c := &w.coach
	if len(body) > room {
		c.page = max(1, room-1)
		most := len(body) - c.page
		if c.scroll < 0 || c.scroll > most {
			c.scroll = most
		}
		more := "pgup for the start"
		if c.scroll < most {
			more = "pgdn to read on"
		}
		body = append(append([]string{}, body[c.scroll:c.scroll+c.page]...), l.attention.Render(more))
	}
	out := append(append(head, body...), foot...)
	return inset(block(out, in, height), 1)
}

func (w *work) coachBody(m *Model, in int) (out []string) {
	l, x := m.look, w.snap.Lesson
	talk := func(lines []app.Line) {
		for _, s := range lines {
			who, st := "Coach  ", l.plain
			if s.Who == "you" {
				who, st = "You    ", l.dim
			}
			for i, line := range wrap(s.Text, in-7, st) {
				if i > 0 {
					who = spaces(7)
				}
				out = append(out, l.dim.Render(who)+line)
			}
		}
	}
	if x.Talk == 0 && !x.Over && len(x.Said) > 1 {
		talk(x.Said[len(x.Said)-2:]) // how the last step ended
		out = append(out, "")
	}
	if x.Over {
		out = append(out, wrap(x.Recap, in, l.plain)...)
		out = append(append(out, ""), wrap("You practised: "+strings.ToLower(strings.Join(x.Skills, ", "))+".", in, l.plain)...)
		if len(x.Saved) > 0 {
			out = append(out, wrap("Saved in this case: "+strings.Join(x.Saved, ", ")+".", in, l.plain)...)
		}
		if len(x.Ideas) > 0 {
			out = append(out, "", l.label("What each step was about"))
			for _, s := range x.Ideas {
				out = append(out, wrap("· "+s, in, l.plain)...)
			}
		}
		return out
	}
	out = append(out, wrap(x.Say, in, l.plain)...)
	if w.coach.command != "" && x.Action != nil {
		out = append(append(out, ""), wrapCommand(w.coach.command, in, l.bold)...)
	}
	if x.Talk > 0 {
		out = append(out, "")
		talk(x.Said[len(x.Said)-x.Talk:])
	}
	if x.Hint != "" {
		out = append(append(out, ""), wrap("Hint "+itoa(x.Hints)+" of "+itoa(app.Hints)+": "+x.Hint, in, l.attention)...)
	}
	return out
}

// coachFoot is the question and where to answer it.
func (w *work) coachFoot(m *Model, in int) (out []string) {
	l, x, c := m.look, w.snap.Lesson, &w.coach
	out = []string{""}
	add := func(rows ...string) { out = append(out, rows...) }
	if x.Over {
		if x.Harder != "" {
			add(wrap(levelOffer(x.Harder), in, l.bold)...)
		}
		return append(out, l.keys(in, w.coachKeys()[:1]))
	}
	switch {
	case c.waits:
		add(paint(in, nil, span{m.spinner() + " ", l.info}, span{"The coach reads your answer…", l.plain}))
	case len(x.Choices) > 0:
		add(wrap(x.Ask, in, l.bold)...)
		for i, s := range x.Choices {
			for j, line := range wrap(s, in-6, lipgloss.NewStyle()) {
				if chosen := w.toRight && i == c.at; j == 0 {
					add(l.row(in, chosen, []span{{line, l.plain}}, nil))
				} else if chosen {
					add(paint(in, nil, span{"  ", l.plain}, l.stamp(line)))
				} else {
					add(l.under(in, false, line))
				}
			}
		}
	case x.Waits != "" && !x.NeedNote:
		add(wrap(x.Waits, in, l.bold)...)
		if x.Action == nil {
			add(l.help("Press esc, choose the target and press r.", in)...)
		}
	default:
		add(wrap(x.Ask, in, l.bold)...)
		if text := c.field.value(); cellWidth(text) > in-5 { // the box shows only its end
			add(wrap(text, in, l.plain)...)
		}
		add(c.field.box(l, in, w.toRight)...)
		if x.NeedNote {
			add(l.dim.Render("It is saved as evidence."))
		}
	}
	if !w.toRight {
		return append(out, l.keys(in, []hint{{"tab", "to answer"}}))
	}
	return append(out, l.keys(in, w.coachKeys()[:1]))
}

// noted says which line of the evidence the coach is asking about.
func (w *work) noted(p app.Port) bool {
	l := w.snap.Lesson
	return w.learns() && l != nil && !l.Over && l.Port == p.Name() && l.Target == p.Host
}

func levelOffer(level string) string {
	return "Try the level " + app.LevelName(level) + " next time?"
}

func (m *Model) offerLevel(level string) tea.Cmd {
	return m.ask(question{title: levelOffer(level), help: levelHelp(level) + ". You can change it at any time.", yes: "Yes", no: "Keep " + app.LevelName(m.work.snap.Level), then: func(m *Model) tea.Cmd {
		return m.setLevel(level, nil)
	}})
}

func levelHelp(level string) string {
	for _, c := range app.Levels {
		if c.Value == level {
			return c.Help
		}
	}
	return ""
}

func (m *Model) setLevel(level string, next func(*Model) tea.Cmd) tea.Cmd {
	said := func(m *Model) tea.Cmd {
		cmd := m.say("The level is " + app.LevelName(level) + " now.")
		if next != nil {
			cmd = tea.Batch(cmd, next(m))
		}
		return cmd
	}
	if w := m.work; w != nil {
		return m.change(func(ctx context.Context) error { return m.app.SetLevel(ctx, w.ws, level) }, said)
	}
	return do(m, func(ctx context.Context) error { return m.app.SetLevel(ctx, nil, level) }, said)
}

// chooseLevel asks how much help there should be.
func (m *Model) chooseLevel(now string, next func(*Model) tea.Cmd) tea.Cmd {
	p := &menu{title: "How much help do you want?", since: m.opts.Now()}
	for i, c := range app.Levels {
		if c.Value == now {
			p.at = i
		}
		p.items = append(p.items, menuItem{c.Label, c.Help, func(m *Model) tea.Cmd { return m.setLevel(c.Value, next) }})
	}
	m.push(p)
	return nil
}

// firstTime explains a kind of action before a learner uses it for the first
// time.
func (m *Model) firstTime(kind, title string, next func(*Model) tea.Cmd) tea.Cmd {
	if !m.work.learns() {
		return next(m)
	}
	type told struct {
		about app.About
		first bool
	}
	return task(m, func(context.Context) (told, error) {
		about, first, err := m.app.FirstTime(kind)
		return told{about, first}, err
	}, func(m *Model, x told, err error) tea.Cmd {
		if err != nil {
			return m.problem(err)
		}
		if !x.first {
			return next(m)
		}
		return m.ask(question{title: "Before you use this for the first time: " + title,
			help: "What it sends: " + x.about.Sends + "\n\nWhat could go wrong: " + x.about.Wrong + "\n\nHow to undo it: " + x.about.Undo,
			yes:  "Run it", no: "Not yet", then: func(m *Model) tea.Cmd {
				return do(m, func(context.Context) error { return m.app.Told(kind) }, next)
			}})
	})
}
