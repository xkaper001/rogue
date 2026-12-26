package learn

import (
	"cmp"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// State is how well a skill went, from the least to the best.
type State int

// The states of a skill and of a finished lesson.
const (
	New State = iota
	Introduced
	Helped
	Alone
)

func (s State) String() string {
	return []string{"not started", "introduced", "done with help", "done alone"}[min(max(s, 0), Alone)]
}

// Skill is what a learner practised.
type Skill struct {
	State State     `json:"state"`
	Hints int       `json:"hints"` // steps that needed help, the last time
	Last  time.Time `json:"last"`
}

// Progress is what Rogue remembers about a learner. It holds no target names,
// evidence or answers.
type Progress struct {
	Level   Level            `json:"level"`
	Offer   bool             `json:"offer"` // suggest another level when it fits
	Skills  map[string]Skill `json:"skills"`
	Lessons map[string]State `json:"lessons"`
	Told    []string         `json:"told"` // kinds of action that were explained once
	Exams   bool             `json:"exams"`
}

func fresh() Progress {
	return Progress{Level: Guided, Offer: true, Skills: map[string]Skill{}, Lessons: map[string]State{}}
}

func (p *Progress) practise(skill string, state State, hints int, now time.Time) {
	old := p.Skills[skill]
	p.Skills[skill] = Skill{max(old.State, state), hints, now}
}

// Introduce notes that a lesson was started. What was known before stays.
func (p *Progress) Introduce(l Lesson, now time.Time) {
	for _, k := range l.Skills {
		if _, ok := p.Skills[k]; !ok {
			p.practise(k, Introduced, 0, now)
		}
	}
}

// Practised is a skill in a list.
type Practised struct {
	ID, Title string
	Skill
}

// Title turns the name of a skill into words.
func Title(skill string) string {
	t := strings.ReplaceAll(skill, "-", " ")
	if t == "" {
		return t
	}
	return strings.ToUpper(t[:1]) + t[1:]
}

// List gives every practised skill in the order of the alphabet.
func (p Progress) List() (out []Practised) {
	for id, s := range p.Skills {
		out = append(out, Practised{id, Title(id), s})
	}
	slices.SortFunc(out, func(a, b Practised) int { return strings.Compare(a.Title, b.Title) })
	return out
}

// Again is the skill that needed the most help the last time, if any did.
func (p Progress) Again() (Practised, bool) {
	list := slices.DeleteFunc(p.List(), func(x Practised) bool { return x.Hints == 0 })
	if len(list) == 0 {
		return Practised{}, false
	}
	return slices.MaxFunc(list, func(a, b Practised) int { return cmp.Compare(a.Hints, b.Hints) }), true
}

// Read opens the learner's file. A missing one is a new learner.
func Read(file string) (Progress, error) {
	p := fresh()
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		return fresh(), err
	}
	if !slices.Contains(Levels, p.Level) {
		p.Level = Guided
	}
	if p.Skills == nil {
		p.Skills = map[string]Skill{}
	}
	if p.Lessons == nil {
		p.Lessons = map[string]State{}
	}
	return p, nil
}

// Write saves the learner's file.
func Write(file string, p Progress) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}
