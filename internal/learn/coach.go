package learn

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Level is how much help the coach gives without being asked.
type Level string

// Levels, from the most help to the least.
const (
	Guided    Level = "guided"
	Coached   Level = "coached"
	Challenge Level = "challenge"
)

// Levels are in order.
var Levels = []Level{Guided, Coached, Challenge}

// Facts is what the case knows about the target of a lesson. All of it may come
// from the target, so it fills in words and never decides what happens next.
type Facts struct {
	Target    string
	Port      string            // the open port the lesson talks about, or ""
	Service   string            // what the scan calls it
	Evidence  string            // the newest result that the lesson asked for
	Done      map[string]string // kinds of action that finished since the start, with their evidence
	OpenPorts []string
	Noted     bool // the learner saved a note since the step began
}

// Line is something that was said.
type Line struct {
	Who  string `json:"who"`
	Text string `json:"text"`
}

// Who says what.
const (
	You   = "you"
	Coach = "coach"
)

// Position is where a learner is in a lesson. It is saved with the workspace.
type Position struct {
	Lesson   string    `json:"lesson"`
	Version  int       `json:"version"`
	Level    Level     `json:"level"`
	Target   string    `json:"target"`
	Started  time.Time `json:"started"`
	Step     string    `json:"step"` // "" once the lesson is over
	Since    time.Time `json:"since"`
	Hints    int       `json:"hints"` // on this step
	Shown    bool      `json:"shown"`
	Options  bool      `json:"options"` // the choices show, whatever the level
	Answered bool      `json:"answered"`
	Tries    int       `json:"tries"` // answers that were not right yet, on this step
	Helped   int       `json:"helped"`
	Skipped  int       `json:"skipped"`
	Talk     int       `json:"talk"` // lines said on this step
	Said     []Line    `json:"said,omitempty"`
}

const mostSaid = 60

// Session is a lesson and where the learner is in it.
type Session struct {
	Lesson Lesson
	At     Position
}

// Begin starts a lesson.
func Begin(l Lesson, level Level, target string, now time.Time) *Session {
	if !slices.Contains(Levels, level) {
		level = Guided
	}
	return &Session{l, Position{Lesson: l.ID, Version: l.Version, Level: level, Target: target, Started: now, Since: now, Step: l.Steps[0].ID}}
}

// Resume goes on where a learner was. A lesson that changed since starts again.
func Resume(l Lesson, p Position) (*Session, error) {
	if p.Lesson != l.ID || p.Version != l.Version || !slices.Contains(Levels, p.Level) || p.Step != "" && l.index(p.Step) < 0 {
		return nil, errors.New("this lesson has changed, so it starts again")
	}
	return &Session{l, p}, nil
}

func (l Lesson) index(step string) int {
	return slices.IndexFunc(l.Steps, func(s Step) bool { return s.ID == step })
}

// Over reports whether the lesson has ended.
func (s *Session) Over() bool { return s.At.Step == "" }

func (s *Session) step() Step { return s.Lesson.Steps[s.Lesson.index(s.At.Step)] }

// Fill puts the facts into a text. The result is only ever shown.
func (f Facts) Fill(text string) string {
	or := func(v, other string) string {
		if v = strings.Join(strings.Fields(v), " "); v == "" {
			return other
		}
		if r := []rune(v); len(r) > 80 {
			v = string(r[:80]) + "…"
		}
		return v
	}
	// All at once, so that a value which looks like a blank is not filled again.
	return strings.TrimSpace(strings.NewReplacer("{target}", or(f.Target, "the target"), "{port}", or(f.Port, "that port"),
		"{service}", or(f.Service, "unknown"), "{evidence}", or(f.Evidence, "your result")).Replace(text))
}

// Offer is the action of a step, ready for the learner to start.
type Offer struct {
	Kind   string
	Target string
	Fields map[string]string
}

// Look is what the coach's pane shows.
type Look struct {
	Title    string
	Step, Of int
	Level    Level
	Say, Ask string
	Choices  []string
	Hint     string // the last one given
	Hints    int    // how many were given
	Action   *Offer
	Waits    string // what the step waits for, once its question is answered
	NeedNote bool
	Said     []Line
	Talk     int // how many of them belong to this step
	Over     bool
	Recap    string
	Ideas    []string // at the end of a challenge
}

// Look describes the present step.
func (s *Session) Look(f Facts) Look {
	out := Look{Title: s.Lesson.Title, Of: len(s.Lesson.Steps), Level: s.At.Level, Said: s.At.Said, Talk: min(s.At.Talk, len(s.At.Said)), Over: s.Over()}
	if out.Over {
		out.Step, out.Recap = out.Of, strings.TrimSpace(s.Lesson.Recap)
		if s.At.Level == Challenge {
			for _, x := range s.Lesson.Steps {
				if applies(x, f) {
					out.Ideas = append(out.Ideas, f.Fill(x.Idea))
				}
			}
		}
		return out
	}
	x := s.step()
	out.Step, out.Hints = s.Lesson.index(x.ID)+1, s.At.Hints
	out.Say, out.Ask = f.Fill(x.Say), f.Fill(x.Ask)
	if s.At.Level == Challenge {
		out.Say, out.Ask = strings.TrimSpace(s.Lesson.Summary), goal(x, f)
	}
	if !s.At.Answered && s.offers() {
		for _, c := range x.Choices {
			out.Choices = append(out.Choices, f.Fill(c.Text))
		}
	}
	if s.At.Hints > 0 {
		out.Hint = f.Fill(x.Hints[s.At.Hints-1])
	}
	if x.Action != nil {
		o := Offer{Kind: x.Action.Kind, Target: f.Target, Fields: map[string]string{}}
		for k, v := range x.Action.Fields {
			o.Fields[k] = f.Fill(v)
		}
		// Coached and Challenge leave the choice of the action to the learner,
		// until they ask to be shown.
		if s.At.Level == Guided || s.At.Shown {
			out.Action = &o
		}
	}
	out.NeedNote = x.Check.Kind == ByNote
	if s.At.Answered && !met(x, s.At, f) {
		out.Waits = goal(x, f)
	}
	return out
}

func (s *Session) offers() bool { return s.At.Level == Guided || s.At.Options }

// goal says what finishes a step.
func goal(x Step, f Facts) string {
	switch x.Check.Kind {
	case ByEvidence:
		about := strings.ReplaceAll(x.Check.Action, "_", " ")
		return f.Fill("Run a " + about + " of {target}.")
	case ByOpenPort:
		return f.Fill("Find an open port on {target}.")
	case ByService:
		return f.Fill("Find out what runs on {target}.")
	case ByNote:
		return "Save a note about what you found."
	}
	return f.Fill(x.Ask)
}

func (s *Session) say(who, text string) {
	s.At.Said = append(s.At.Said, Line{who, text})
	s.At.Talk++
	if n := len(s.At.Said); n > mostSaid {
		s.At.Said = slices.Clone(s.At.Said[n-mostSaid:])
	}
}

// Choose answers with one of the choices.
func (s *Session) Choose(i int, f Facts, now time.Time) error {
	if s.Over() || s.At.Answered {
		return nil
	}
	x := s.step()
	if i < 0 || i >= len(x.Choices) {
		return errors.New("there is no such answer")
	}
	c := x.Choices[i]
	s.say(You, f.Fill(c.Text))
	s.reply(c.OK, f.Fill(c.Reply))
	s.Move(f, now)
	return nil
}

func (s *Session) reply(right bool, text string) {
	s.say(Coach, text)
	if right {
		s.At.Answered = true
		return
	}
	s.At.Tries++
}

// Known answers in the learner's own words, as far as Rogue can judge that
// without an AI. When it cannot, it shows the choices.
func (s *Session) Known(text string, f Facts, now time.Time) bool {
	if s.Over() || s.At.Answered || strings.TrimSpace(text) == "" {
		return true
	}
	x := s.step()
	for i, c := range x.Choices {
		if same(text, f.Fill(c.Text)) {
			_ = s.Choose(i, f, now)
			return true
		}
	}
	accept := x.Accept
	if x.Check.Kind == ByOpenPort { // any port that is open is a right answer
		accept = slices.Clone(accept)
		for _, p := range f.OpenPorts {
			number, _, _ := strings.Cut(p, "/")
			accept = append(accept, number)
		}
	}
	for _, a := range accept {
		if !mentions(text, f.Fill(a)) {
			continue
		}
		i := slices.IndexFunc(x.Choices, func(c Choice) bool { return c.OK })
		s.say(You, strings.TrimSpace(text))
		s.reply(true, f.Fill(x.Choices[i].Reply))
		s.Move(f, now)
		return true
	}
	return false
}

// Unjudged is for when there is no AI to judge the learner's own words.
func (s *Session) Unjudged(text string) {
	if s.Over() || s.At.Answered {
		return
	}
	s.say(You, strings.TrimSpace(text))
	s.say(Coach, "Without an AI I can't judge your own words. That doesn't make them wrong. Pick the answer that comes closest.")
	s.At.Options = true
}

// Judged takes what a model thinks of an answer. It decides only whether the
// question is answered, never whether something was done.
func (s *Session) Judged(step, text string, right bool, reply string, f Facts, now time.Time) {
	if s.At.Step != step || s.At.Answered { // the learner went on meanwhile
		return
	}
	s.say(You, strings.TrimSpace(text))
	s.reply(right, strings.TrimSpace(reply))
	s.Move(f, now)
}

// Hint gives the next hint. Where nothing can judge open answers, the choices
// appear too.
func (s *Session) Hint(withAI bool) {
	if s.Over() {
		return
	}
	if s.At.Hints == 0 {
		s.At.Helped++
	}
	s.At.Hints = min(Hints, s.At.Hints+1)
	s.At.Shown = s.At.Shown || s.At.Hints == Hints
	if !withAI {
		s.At.Options = true
	}
}

// Show gives the full answer. The learner still uses it once themselves.
func (s *Session) Show() {
	if s.Over() {
		return
	}
	if s.At.Hints == 0 {
		s.At.Helped++
	}
	s.At.Hints, s.At.Shown, s.At.Options = Hints, true, true
}

// Skip goes to the next step, without any judgement.
func (s *Session) Skip(f Facts, now time.Time) {
	if s.Over() {
		return
	}
	s.At.Skipped++
	s.next(f, now)
}

// Move goes on when the case shows that the step is done.
func (s *Session) Move(f Facts, now time.Time) (moved bool) {
	for !s.Over() && met(s.step(), s.At, f) {
		s.next(f, now)
		// What was found or noted before a step does not finish the next one.
		f.Noted = false
		moved = true
	}
	return moved
}

func (s *Session) next(f Facts, now time.Time) {
	s.At.Talk = 0
	for i := s.Lesson.index(s.At.Step) + 1; i < len(s.Lesson.Steps); i++ {
		if x := s.Lesson.Steps[i]; applies(x, f) {
			s.At.Step, s.At.Since = x.ID, now
			s.At.Hints, s.At.Shown, s.At.Options, s.At.Answered, s.At.Tries = 0, false, false, false, 0
			return
		}
	}
	s.At.Step, s.At.Since = "", now
}

func applies(x Step, f Facts) bool {
	switch x.When {
	case OpenPort:
		return len(f.OpenPorts) > 0
	case NoOpenPort:
		return len(f.OpenPorts) == 0
	}
	return true
}

// met reports whether a step is done. A question must be answered as well, except
// where doing the thing is the answer.
func met(x Step, p Position, f Facts) bool {
	switch x.Check.Kind {
	case ByAnswer:
		return p.Answered
	case ByEvidence:
		return f.Done[x.Check.Action] != ""
	case ByOpenPort:
		return p.Answered && len(f.OpenPorts) > 0
	case ByService:
		return p.Answered && f.Service != ""
	case ByNote:
		return f.Noted
	}
	return false
}

// Harder suggests another level after a lesson, or "" if this one fits. It is
// only ever a question to the learner.
func (s *Session) Harder() Level {
	i := slices.Index(Levels, s.At.Level)
	switch {
	case !s.Over() || s.At.Skipped > 0:
		return ""
	case s.At.Helped == 0 && i < len(Levels)-1:
		return Levels[i+1]
	case s.At.Helped*2 > len(s.Lesson.Steps) && i > 0:
		return Levels[i-1]
	}
	return ""
}

func words(text string) []string {
	return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != ':' })
}

func same(a, b string) bool { return slices.Equal(words(a), words(b)) }

var small = []string{"a", "an", "the", "it", "to", "in", "on", "of", "my", "own", "any", "is"}

// mentions reports whether a text has every word of an idea, except the small
// ones. "I am not sure" must not count, so a text that says no never matches.
func mentions(text, idea string) bool {
	have := words(text)
	for i := range have {
		have[i] = strings.Trim(have[i], ".:")
	}
	for _, w := range []string{"not", "no", "don", "without", "never", "nothing", "isn", "doesn"} {
		if slices.Contains(have, w) {
			return false
		}
	}
	found := false
	for _, w := range words(idea) {
		if slices.Contains(small, w) {
			continue
		}
		if !slices.Contains(have, strings.Trim(w, ".:")) {
			return false
		}
		found = true
	}
	return found
}

// Remember adds a finished lesson to what the learner has practised.
func (s *Session) Remember(p *Progress, now time.Time) {
	if !s.Over() {
		return
	}
	state := Alone
	switch {
	case s.At.Skipped > 0:
		state = Introduced
	case s.At.Helped > 0:
		state = Helped
	}
	for _, k := range s.Lesson.Skills {
		p.practise(k, state, s.At.Helped, now)
	}
	p.Lessons[s.Lesson.ID] = max(p.Lessons[s.Lesson.ID], state)
}

// NoteDraft starts a note that the learner puts into their own words.
func NoteDraft(f Facts) string {
	if len(f.OpenPorts) == 0 {
		return f.Fill("The scan of {target} found no open ports. It is saved as {evidence}.")
	}
	return f.Fill(fmt.Sprintf("The scan of {target} found %s open. It is saved as {evidence}.", strings.Join(f.OpenPorts[:min(5, len(f.OpenPorts))], ", ")))
}
