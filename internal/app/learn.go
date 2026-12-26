package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/learn"
	"github.com/xkaper001/rogue/internal/scope"
)

// Lesson is one line of the lesson list.
type Lesson struct {
	ID, Title, About string
	Summary          string
	Minutes          int
	Skills           []string
	State            string // how it went, or ""
	Soon             bool   // it is not written yet
}

// Levels are how much help the coach gives.
var Levels = []Choice{
	{string(learn.Guided), "Guided", "Explains terms and helps build commands"},
	{string(learn.Coached), "Coached", "Open questions, and hints when you ask"},
	{string(learn.Challenge), "Challenge", "A goal and little else"},
}

// Hints is how many there are for each step.
const Hints = learn.Hints

// Line is something the learner or the coach said.
type Line = learn.Line

// LevelName is the word for a level.
func LevelName(level string) string {
	for _, c := range Levels {
		if c.Value == level {
			return c.Label
		}
	}
	return Levels[0].Label
}

// starters is the order of the lessons. The rest is written once a beginner has
// tried the first one.
var starters = []Lesson{
	{ID: "permission-and-scope", Title: "Permission and scope", About: "what you may test, and why it matters"},
	{ID: "networks-and-ports", Title: "Networks and ports", About: "how computers find each other"},
	{ID: "first-scan", Title: "Your first scan", About: "find what's open"},
	{ID: "first-web-server", Title: "Your first web server", About: "read what a server says about itself"},
	{ID: "web-basics", Title: "Web basics", About: "pages, requests and responses"},
	{ID: "hidden-pages", Title: "Finding hidden pages", About: "what isn't linked"},
	{ID: "common-web-problems", Title: "Common web problems", About: "the ones you'll meet most"},
	{ID: "is-it-real", Title: "Is it real?", About: "proving a finding"},
	{ID: "good-finding", Title: "Writing a good finding", About: "so someone can fix it"},
	{ID: "full-test", Title: "A full test, start to finish", About: "everything together"},
}

// LessonNow is what the coach's pane shows.
type LessonNow struct {
	ID, Target, StepID string
	learn.Look
	Harder string // another level to suggest, or ""
	Port   string // the port it is about, such as 80/tcp
	Skills []string
	Saved  []string // the evidence since the start, once the lesson is over
	Draft  string   // the start of a note
}

// Fields of the action that a step offers.
func (l LessonNow) Fields() (kind string, fields map[string]string) {
	if l.Action == nil {
		return "", nil
	}
	fields = map[string]string{"target": l.Action.Target}
	for k, v := range l.Action.Fields {
		fields[k] = v
	}
	return l.Action.Kind, fields
}

func (w *Workspace) lessonFile() string { return filepath.Join(w.folder, ".rogue", "lesson.json") }

func builtLesson(id string) (learn.Lesson, error) {
	list, err := learn.Built()
	if err != nil {
		return learn.Lesson{}, err
	}
	if i := slices.IndexFunc(list, func(l learn.Lesson) bool { return l.ID == id }); i >= 0 {
		return list[i], nil
	}
	return learn.Lesson{}, errors.New("this lesson is not written yet")
}

// study changes the place in the lesson, goes on if the case shows that a step
// is done, and saves it. Without a change it only looks.
func (w *Workspace) study(ctx context.Context, change func(*learn.Session, learn.Facts)) (*LessonNow, error) {
	w.studying.Lock()
	defer w.studying.Unlock()
	var at learn.Position
	if err := readAt(w.lessonFile(), &at); err != nil || at.Lesson == "" {
		return nil, err
	}
	l, err := builtLesson(at.Lesson)
	if err != nil {
		return nil, nil // it left Rogue
	}
	s, err := learn.Resume(l, at)
	if err != nil {
		s = learn.Begin(l, at.Level, at.Target, time.Now())
	}
	f, err := w.facts(ctx, s.At)
	if err != nil {
		return nil, err
	}
	over := s.Over()
	if change != nil {
		change(s, f)
	}
	moved := s.Move(f, time.Now())
	if s.Over() && !over {
		if err := w.a.changeLearner(func(p *learn.Progress) { s.Remember(p, time.Now()) }); err != nil {
			return nil, err
		}
	}
	if change != nil || moved {
		if err := writeAt(w.lessonFile(), s.At); err != nil {
			return nil, err
		}
		w.changed()
	}
	out := &LessonNow{ID: l.ID, Target: s.At.Target, StepID: s.At.Step, Look: s.Look(f), Draft: learn.NoteDraft(f)}
	if len(f.OpenPorts) > 0 && out.Mentions(f.Port) {
		out.Port = f.OpenPorts[0]
	}
	for _, x := range l.Skills {
		out.Skills = append(out.Skills, learn.Title(x))
	}
	if p, err := w.a.learner(); err == nil && p.Offer {
		if out.Harder = string(s.Harder()); out.Harder == string(p.Level) {
			out.Harder = ""
		}
	}
	if s.Over() {
		out.Saved, err = w.savedSince(ctx, s.At.Started)
	}
	return out, err
}

// Mentions reports whether the present question is about a port.
func (l LessonNow) Mentions(port string) bool {
	return port != "" && (strings.Contains(l.Say, port) || slices.Contains(l.Choices, port) || strings.Contains(l.StepID, "read"))
}

func (w *Workspace) savedSince(ctx context.Context, start time.Time) (out []string, err error) {
	list, err := w.e.Case().EvidenceList(ctx)
	for _, e := range slices.Backward(list) { // the oldest first
		if e.DeletedAt.IsZero() && !e.CreatedAt.Before(start.Truncate(time.Millisecond)) {
			out = append(out, e.ID())
		}
	}
	return out, err
}

// changed makes the screen look at the case again.
func (w *Workspace) changed() {
	w.mu.Lock()
	w.reload = true
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// facts is what the case says about the target since the lesson started.
func (w *Workspace) facts(ctx context.Context, at learn.Position) (learn.Facts, error) {
	c := w.e.Case()
	f := learn.Facts{Target: at.Target, Done: map[string]string{}}
	since := func(t, from time.Time) bool { return !t.Before(from.Truncate(time.Millisecond)) }
	actions, err := c.LastActions(ctx, 100)
	if err != nil {
		return f, err
	}
	for _, a := range slices.Backward(actions) {
		if a.State != casefile.StateDone || !since(a.StartedAt, at.Started) ||
			!slices.ContainsFunc(a.Targets, func(t casefile.ActionTarget) bool {
				s := short(t.Target)
				return s == at.Target || Within(at.Target, s)
			}) {
			continue
		}
		made, err := c.EvidenceOf(ctx, a.ID)
		if err != nil {
			return f, err
		}
		if len(made) > 0 {
			f.Evidence = EvidenceID(made[0])
			f.Done[a.Kind] = f.Evidence
		}
	}
	ports, err := c.Ports(ctx)
	if err != nil {
		return f, err
	}
	for _, p := range portViews(ports) {
		if p.Host != at.Target || !p.IsOpen() || !since(p.SeenAt, at.Started) {
			continue
		}
		if len(f.OpenPorts) == 0 {
			f.Port = strconv.Itoa(p.Number)
			if f.Service = p.Product; f.Service == "" {
				f.Service = p.Service()
			}
		}
		f.OpenPorts = append(f.OpenPorts, p.Name())
	}
	list, err := c.EvidenceList(ctx)
	for _, e := range list {
		if e.Kind == casefile.Note && e.DeletedAt.IsZero() && since(e.CreatedAt, at.Since) {
			f.Noted = true
		}
	}
	return f, err
}

// CanLearn reports whether a lesson can be about a target.
func CanLearn(t Target) bool {
	return t.State == InScope && (t.Kind == HostTarget || t.Kind == NameTarget && t.Whole)
}

// MayPractise says why this is no place to try things out, or nil.
func (w *Workspace) MayPractise(ctx context.Context) error {
	rev, err := w.e.Case().CurrentScope(ctx)
	switch {
	case errors.Is(err, casefile.ErrNoScope):
		return errors.New("choose what you may test first")
	case err != nil:
		return err
	case rev.Terms.Permission == scope.Client:
		return errors.New("this work belongs to a client, and a client's systems are not for practising. Make a workspace for your own lab or a training platform")
	case rev.Terms.Permission == scope.NoPermission:
		return errors.New("nobody has said yet that you may test this")
	}
	return nil
}

// StartLesson opens a lesson about a target. With again, it starts from the
// beginning.
func (w *Workspace) StartLesson(ctx context.Context, id string, target Target, again bool) error {
	l, err := builtLesson(id)
	if err != nil {
		return err
	}
	if err := w.MayPractise(ctx); err != nil {
		return err
	}
	switch {
	case target.State != InScope:
		return errors.New("choose a target that is in scope")
	case target.Kind == RangeTarget:
		return errors.New("a lesson is about one machine. Choose an address, or find live hosts in this range first")
	case target.Kind == NameTarget && !target.Whole:
		return errors.New("only this website is in scope, and the lesson looks at the whole machine. Choose an address")
	}
	p, err := w.a.learner()
	if err != nil {
		return err
	}
	w.studying.Lock()
	var at learn.Position
	err = readAt(w.lessonFile(), &at)
	if err == nil && (again || at.Lesson != id || at.Target != target.Name || at.Step == "") {
		err = writeAt(w.lessonFile(), learn.Begin(l, p.Level, target.Name, time.Now()).At)
	}
	w.studying.Unlock()
	if err != nil {
		return err
	}
	w.changed()
	return w.a.changeLearner(func(p *learn.Progress) { p.Introduce(l, time.Now()) })
}

// LeaveLesson forgets the place in the lesson.
func (w *Workspace) LeaveLesson() error {
	w.studying.Lock()
	defer w.studying.Unlock()
	err := os.Remove(w.lessonFile())
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	w.changed()
	return err
}

// Choose answers the coach with one of the choices.
func (w *Workspace) Choose(ctx context.Context, step string, choice int) error {
	var wrong error
	_, err := w.study(ctx, func(s *learn.Session, f learn.Facts) {
		if s.At.Step == step {
			wrong = s.Choose(choice, f, time.Now())
		}
	})
	return errors.Join(err, wrong)
}

// AnswerCoach answers in the learner's own words. An AI judges what Rogue cannot,
// if there is one.
func (w *Workspace) AnswerCoach(ctx context.Context, words string) error {
	known, step := false, ""
	var ask agent.Question
	_, err := w.study(ctx, func(s *learn.Session, f learn.Facts) {
		if known = s.Known(words, f, time.Now()); !known {
			step, ask = s.At.Step, question(s, f, words)
		}
	})
	if err != nil || known {
		return err
	}
	right, reply, problem := w.agent.Judge(ctx, ask)
	_, err = w.study(ctx, func(s *learn.Session, f learn.Facts) {
		if problem == nil {
			s.Judged(step, words, right, reply, f, time.Now())
		} else if s.At.Step == step {
			s.Unjudged(words)
		}
	})
	if errors.Is(problem, ErrNoAI) || problem == nil {
		return err
	}
	return errors.Join(err, fmt.Errorf("the AI could not judge your answer: %w", problem))
}

func question(s *learn.Session, f learn.Facts, words string) agent.Question {
	x := s.Lesson.Steps[slices.IndexFunc(s.Lesson.Steps, func(x learn.Step) bool { return x.ID == s.At.Step })]
	q := agent.Question{Target: f.Target, Idea: x.Idea, Say: f.Fill(x.Say), Ask: f.Fill(x.Ask), Answer: strings.TrimSpace(words)}
	for _, a := range x.Accept {
		q.Counts = append(q.Counts, f.Fill(a))
	}
	return q
}

// Hint asks for the next hint.
func (w *Workspace) Hint(ctx context.Context) error {
	_, noAI := w.chosenAI()
	_, err := w.study(ctx, func(s *learn.Session, _ learn.Facts) { s.Hint(noAI == nil) })
	return err
}

// ShowMe asks for the full answer.
func (w *Workspace) ShowMe(ctx context.Context) error {
	_, err := w.study(ctx, func(s *learn.Session, _ learn.Facts) { s.Show() })
	return err
}

// SkipStep goes to the next step.
func (w *Workspace) SkipStep(ctx context.Context) error {
	_, err := w.study(ctx, func(s *learn.Session, f learn.Facts) { s.Skip(f, time.Now()) })
	return err
}

// SaveNote keeps a note as evidence.
func (w *Workspace) SaveNote(ctx context.Context, text string) (string, error) {
	return w.e.SaveNote(ctx, text)
}

// agentSettings adds what the coach needs to know in Learn mode.
func (w *Workspace) agentSettings() agent.Settings {
	s := w.a.agentSettings()
	s.Teach = agent.Teach{Level: string(learn.Guided), Client: true} // until something else is known
	if rev, err := w.e.Case().CurrentScope(context.Background()); err == nil {
		s.Teach.Client, s.Teach.Platform = rev.Terms.Permission == scope.Client, rev.Terms.Permission == scope.Training
	}
	if p, err := w.a.learner(); err == nil {
		s.Teach.Level = string(p.Level)
		if x, ok := p.Again(); ok {
			s.Teach.Practice = x.Title
		}
	}
	return s
}
