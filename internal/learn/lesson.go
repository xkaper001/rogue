// Package learn holds the lessons, the coach that walks through them and what a
// learner has practised. It only knows words and plain facts about a case. It
// cannot start anything.
package learn

import (
	"embed"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/goccy/go-yaml"
)

// Lesson is one lesson file.
type Lesson struct {
	ID      string   `yaml:"id"`
	Version int      `yaml:"version"`
	Title   string   `yaml:"title"`
	Summary string   `yaml:"summary"`
	Minutes int      `yaml:"minutes"`
	After   []string `yaml:"after"`
	Needs   []string `yaml:"needs"`
	Skills  []string `yaml:"skills"`
	Steps   []Step   `yaml:"steps"`
	Recap   string   `yaml:"recap"`
}

// Step teaches one idea with one question.
type Step struct {
	ID      string   `yaml:"id"`
	Idea    string   `yaml:"idea"`
	When    string   `yaml:"when"`
	Say     string   `yaml:"say"`
	Ask     string   `yaml:"ask"`
	Choices []Choice `yaml:"choices"`
	Accept  []string `yaml:"accept"`
	Hints   []string `yaml:"hints"`
	Action  *Action  `yaml:"action"`
	Check   Check    `yaml:"check"`
}

// Choice is an answer to pick.
type Choice struct {
	Text  string `yaml:"text"`
	OK    bool   `yaml:"ok"`
	Reply string `yaml:"reply"`
}

// Action is a built-in action that a step offers. The learner starts it.
type Action struct {
	Kind   string            `yaml:"kind"`
	Target string            `yaml:"target"`
	Fields map[string]string `yaml:"fields"`
}

// Check says what must be true to finish a step.
type Check struct {
	Kind   string
	Action string // for ByEvidence, the kind of action
}

// The checks. A lesson cannot invent others.
const (
	ByAnswer   = "answered"
	ByEvidence = "evidence"
	ByOpenPort = "open_port"
	ByService  = "service_seen"
	ByNote     = "note"
)

// The conditions of a step.
const (
	OpenPort   = "open_port"
	NoOpenPort = "no_open_port"
)

const needsTarget = "in_scope_target"

// UnmarshalYAML reads "answered" and "evidence: service_scan" alike.
func (c *Check) UnmarshalYAML(read func(any) error) error {
	var v any
	if err := read(&v); err != nil {
		return err
	}
	switch v := v.(type) {
	case string:
		*c = Check{Kind: v}
		return nil
	case map[string]any:
		if len(v) != 1 {
			return errors.New("a check has one part")
		}
		for name, x := range v {
			if kind, ok := x.(string); ok && name == ByEvidence {
				*c = Check{ByEvidence, kind}
				return nil
			}
			if x == true && name != ByEvidence {
				*c = Check{Kind: name}
				return nil
			}
		}
	}
	return errors.New("this check makes no sense")
}

const (
	mostBytes = 256 << 10
	mostSteps = 50
	// Hints is how many every step has: nudge, technique, partial, full answer.
	Hints = 4
)

var (
	goodID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	blank  = regexp.MustCompile(`\{[^{}]*\}`)
	values = []string{"{target}", "{port}", "{service}", "{evidence}"}
)

// Parse reads a lesson. The kinds are the built-in actions that exist.
func Parse(b []byte, kinds []string) (l Lesson, err error) {
	defer func() { // a broken file must never stop Rogue
		if recover() != nil {
			l, err = Lesson{}, errors.New("the lesson file cannot be read")
		}
	}()
	if len(b) > mostBytes {
		return l, errors.New("the lesson file is too large")
	}
	if err := yaml.UnmarshalWithOptions(b, &l, yaml.Strict()); err != nil {
		return Lesson{}, fmt.Errorf("the lesson file cannot be read: %w", err)
	}
	if err := l.check(kinds); err != nil {
		return Lesson{}, fmt.Errorf("lesson %q: %w", l.ID, err)
	}
	return l, nil
}

func (l Lesson) check(kinds []string) error {
	switch {
	case !goodID.MatchString(l.ID), l.Version < 1, l.Minutes < 1:
		return errors.New("its name, version or length is missing")
	case l.Title == "", l.Summary == "", l.Recap == "", len(l.Skills) == 0:
		return errors.New("its title, summary, recap or skills are missing")
	case len(l.Steps) == 0 || len(l.Steps) > mostSteps:
		return errors.New("the number of steps is wrong")
	}
	for _, n := range l.Needs {
		if n != needsTarget {
			return fmt.Errorf("it needs %q, which Rogue does not know", n)
		}
	}
	seen := map[string]bool{}
	for _, s := range l.Steps {
		if seen[s.ID] {
			return fmt.Errorf("step %q is there twice", s.ID)
		}
		seen[s.ID] = true
		if err := s.check(kinds); err != nil {
			return fmt.Errorf("step %q: %w", s.ID, err)
		}
	}
	for _, t := range append([]string{l.Title, l.Summary, l.Recap}, l.Skills...) {
		if blank.MatchString(t) {
			return errors.New("only steps can have values to fill in")
		}
	}
	return nil
}

func (s Step) check(kinds []string) error {
	switch {
	case !goodID.MatchString(s.ID), s.Idea == "", s.Say == "", s.Ask == "":
		return errors.New("its name, idea, text or question is missing")
	case strings.Count(s.Ask, "?") > 1:
		return errors.New("it asks more than one question")
	case !slices.Contains([]string{"", OpenPort, NoOpenPort}, s.When):
		return fmt.Errorf("Rogue does not know the condition %q", s.When)
	case len(s.Hints) != Hints || slices.Contains(s.Hints, ""):
		return errors.New("it needs exactly four hints")
	case len(s.Accept) == 0 || slices.Contains(s.Accept, ""):
		return errors.New("it does not say which ideas count")
	case !slices.ContainsFunc(s.Choices, func(c Choice) bool { return c.OK }):
		return errors.New("no choice is right")
	case !slices.Contains([]string{ByAnswer, ByEvidence, ByOpenPort, ByService, ByNote}, s.Check.Kind):
		return fmt.Errorf("Rogue does not know the check %q", s.Check.Kind)
	case s.Check.Kind == ByEvidence && !slices.Contains(kinds, s.Check.Action):
		return fmt.Errorf("Rogue has no action %q", s.Check.Action)
	}
	texts := append([]string{s.Say, s.Ask, s.Idea}, append(slices.Clone(s.Hints), s.Accept...)...)
	for _, c := range s.Choices {
		if c.Text == "" || c.Reply == "" {
			return errors.New("a choice has no text or reply")
		}
		texts = append(texts, c.Text, c.Reply)
	}
	if a := s.Action; a != nil {
		if !slices.Contains(kinds, a.Kind) {
			return fmt.Errorf("Rogue has no action %q", a.Kind)
		}
		// A lesson never names a machine of its own.
		if a.Target != "{target}" {
			return errors.New("its action may only be about {target}")
		}
		for _, v := range a.Fields {
			texts = append(texts, v)
		}
	}
	for _, t := range texts {
		for _, v := range blank.FindAllString(t, -1) {
			if !slices.Contains(values, v) {
				return fmt.Errorf("Rogue has no value for %s", v)
			}
		}
	}
	return nil
}

//go:embed lessons/*.yaml
var files embed.FS

// Built returns the lessons that Rogue comes with.
var Built = sync.OnceValues(func() ([]Lesson, error) {
	list, err := files.ReadDir("lessons")
	if err != nil {
		return nil, err
	}
	var out []Lesson
	for _, f := range list {
		b, err := files.ReadFile("lessons/" + f.Name())
		if err != nil {
			return nil, err
		}
		l, err := Parse(b, Kinds)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
})
