package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// sections holds the written sections as they are drawn in the preview. Drawing
// a long one takes a while, so each is drawn once, away from the screen.
type sections struct {
	drawn   drawing
	rows    map[string][]string // by their text
	working bool
}

// drawing is what the lines depend on.
type drawing struct {
	text  [4]string
	w     int
	theme string
}

func previewWidth(w int) int { return max(1, min(w-4, 110)) }

// readMarkdown starts drawing what the preview needs and does not have yet.
func (m *Model) readMarkdown() tea.Cmd {
	r, ok := m.screen.(*reportScreen)
	if !ok || r.tab != reportPreview || r.data == nil || r.sections.working {
		return nil
	}
	want := drawing{w: previewWidth(m.w), theme: m.look.Name}
	for i := range want.text {
		want.text[i] = *app.ReportSection(&r.text, i)
	}
	s := &r.sections
	if s.rows != nil && s.drawn == want {
		return nil
	}
	have := s.rows
	if s.drawn.w != want.w || s.drawn.theme != want.theme {
		have = nil
	}
	l := m.look
	s.working = true
	return task(m, func(context.Context) (map[string][]string, error) {
		rows := map[string][]string{}
		for _, text := range want.text {
			if rows[text] = have[text]; rows[text] == nil {
				rows[text] = markdown(l, text, want.w)
			}
		}
		return rows, nil
	}, func(_ *Model, rows map[string][]string, _ error) tea.Cmd {
		s.drawn, s.rows, s.working = want, rows, false
		return nil // if something changed meanwhile, it starts again
	})
}

// written returns the lines of a section, or its plain text until they are
// ready.
func (r *reportScreen) written(l look, w int) func(string) []string {
	return func(text string) []string {
		if s := r.sections; s.drawn.w == w && s.drawn.theme == l.Name {
			if rows, ok := s.rows[text]; ok {
				return rows
			}
		}
		return wrap(text, w, l.plain)
	}
}
