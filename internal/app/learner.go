package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/xkaper001/rogue/internal/learn"
)

const learnerFile = "learner.json"

func learnerPath() (string, error) {
	dir, err := home()
	return filepath.Join(dir, learnerFile), err
}

func (a *App) learner() (learn.Progress, error) {
	file, err := learnerPath()
	if err != nil {
		return learn.Progress{}, err
	}
	return learn.Read(file)
}

func (a *App) changeLearner(change func(*learn.Progress)) error {
	a.files.Lock()
	defer a.files.Unlock()
	p, err := a.learner()
	if err != nil {
		return err
	}
	change(&p)
	file, err := learnerPath()
	if err != nil {
		return err
	}
	return learn.Write(file, p)
}

// Lessons lists them all, in their order.
func (a *App) Lessons() ([]Lesson, error) {
	built, err1 := learn.Built()
	p, err2 := a.learner()
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	out := slices.Clone(starters)
	for i := range out {
		x := &out[i]
		n := slices.IndexFunc(built, func(l learn.Lesson) bool { return l.ID == x.ID })
		if x.Soon = n < 0; x.Soon {
			continue
		}
		l := built[n]
		x.Title, x.Summary, x.Minutes = l.Title, l.Summary, l.Minutes
		for _, s := range l.Skills {
			x.Skills = append(x.Skills, learn.Title(s))
		}
		if s := p.Lessons[l.ID]; s > learn.Introduced {
			x.State = s.String()
		} else if s == learn.Introduced {
			x.State = "seen, with steps skipped"
		}
	}
	return out, nil
}

// Learner is what the settings show of the learner.
type Learner struct {
	Level  string
	Offer  bool // suggest another level when it fits
	Skills []LearnerSkill
	Again  string // the skill that needed the most help the last time
	Lesson string // that practises it
}

// LearnerSkill is something that was practised.
type LearnerSkill struct{ Title, State string }

// Learner reads what Rogue remembers about the learner.
func (a *App) Learner() (Learner, error) {
	p, err := a.learner()
	if err != nil {
		return Learner{}, err
	}
	out := Learner{Level: string(p.Level), Offer: p.Offer}
	for _, s := range p.List() {
		out.Skills = append(out.Skills, LearnerSkill{s.Title, s.State.String()})
	}
	if x, ok := p.Again(); ok {
		out.Again = fmt.Sprintf("%s needed help with %d of its steps last time.", x.Title, x.Hints)
		if built, err := learn.Built(); err == nil {
			for _, l := range built {
				if slices.ContainsFunc(l.Skills, func(s string) bool { return learn.Title(s) == x.Title }) {
					out.Lesson = l.ID
				}
			}
		}
	}
	return out, nil
}

// SetLevel changes how much help there is, also in the lesson that is open.
func (a *App) SetLevel(ctx context.Context, w *Workspace, level string) error {
	if !slices.Contains(learn.Levels, learn.Level(level)) {
		return errors.New("there is no level " + level)
	}
	err := a.changeLearner(func(p *learn.Progress) { p.Level = learn.Level(level) })
	if err != nil || w == nil {
		return err
	}
	_, err = w.study(ctx, func(s *learn.Session, _ learn.Facts) {
		if !s.Over() {
			s.At.Level = learn.Level(level)
		}
	})
	return err
}

// ExamNotice reports, only once, that the learner should hear about exams.
func (a *App) ExamNotice() (bool, error) {
	p, err := a.learner()
	if err != nil || p.Exams {
		return false, err
	}
	return true, a.changeLearner(func(p *learn.Progress) { p.Exams = true })
}

// OfferLevels says whether Rogue may suggest another level.
func (a *App) OfferLevels(yes bool) error {
	return a.changeLearner(func(p *learn.Progress) { p.Offer = yes })
}

// ExportLearner copies the learner's file to a place of their choice. It never
// replaces a file.
func (a *App) ExportLearner(to string) (string, error) {
	p, err := a.learner()
	if err != nil {
		return "", err
	}
	if to, err = path(to); err != nil {
		return "", err
	}
	if _, err := os.Lstat(to); err == nil {
		return "", errors.New("there is already a file at " + to)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return to, learn.Write(to, p)
}

// ForgetLearner deletes what Rogue remembers about the learner. The level stays.
func (a *App) ForgetLearner() error {
	p, err := a.learner()
	level := learn.Guided
	if err == nil { // a broken file can be deleted too
		level = p.Level
	}
	a.files.Lock()
	file, err := learnerPath()
	if err == nil {
		if err = os.Remove(file); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	a.files.Unlock()
	if err != nil || level == learn.Guided {
		return err
	}
	return a.changeLearner(func(p *learn.Progress) { p.Level = level })
}

// About explains a kind of action to a beginner.
type About = learn.About

// FirstTime explains an action that the learner has never started before.
func (a *App) FirstTime(kind string) (About, bool, error) {
	p, err := a.learner()
	if err != nil {
		return About{}, false, err
	}
	about, ok := learn.Explain(kind)
	return about, ok && !slices.Contains(p.Told, kind), nil
}

// Told remembers that an action was explained.
func (a *App) Told(kind string) error {
	return a.changeLearner(func(p *learn.Progress) {
		if !slices.Contains(p.Told, kind) {
			p.Told = append(p.Told, kind)
		}
	})
}
