package ui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// pathHelp suggests names while a path is typed. A folder can be slow to read,
// so only one is read at a time, and an answer about older text is dropped.
type pathHelp struct {
	kind  app.PathKind
	typed string // what got is about
	got   app.Paths
	stop  context.CancelFunc // set while a folder is read
	tab   bool               // tab was pressed before the answer came
}

const pathLines = 5 // under the field, so that nothing jumps while typing

// forPath makes the field suggest names on this computer.
func (f *field) forPath(kind app.PathKind) *field {
	if kind != app.NoPath {
		f.paths = &pathHelp{kind: kind}
	}
	return f
}

// suggest looks for names that fit what is typed now.
func (m *Model) suggest(f *field) tea.Cmd {
	h, typed := f.paths, f.raw()
	if h == nil || h.typed == typed && h.stop == nil {
		return nil
	}
	if h.stop != nil {
		h.stop() // its answer asks again
		return nil
	}
	ctx, stop := context.WithCancel(m.ctx)
	h.stop = stop
	return task(m, func(context.Context) (app.Paths, error) {
		defer stop()
		return m.app.SuggestPaths(ctx, typed, h.kind)
	}, func(m *Model, got app.Paths, err error) tea.Cmd {
		h.stop = nil
		if f.raw() != typed || err != nil && m.ctx.Err() == nil {
			return m.suggest(f)
		}
		h.typed, h.got = typed, got
		if h.tab {
			return m.complete(f)
		}
		return nil
	})
}

// complete adds what is certain.
func (m *Model) complete(f *field) tea.Cmd {
	h := f.paths
	if h == nil {
		return nil
	}
	if h.tab = h.typed != f.raw(); h.tab {
		return m.suggest(f)
	}
	if h.got.Full != "" {
		f.set(h.got.Full)
	}
	return m.suggest(f)
}

// typed gives a key to the field, which may complete a path.
func (m *Model) typed(f *field, k tea.KeyPressMsg) tea.Cmd {
	if k.String() == "tab" {
		return m.complete(f)
	}
	f.key(k)
	if f.paths != nil {
		f.paths.tab = false
	}
	return m.suggest(f)
}

// names draws the suggestions in at most h lines, and always as many.
func (f *field) names(l look, w, h int) []string {
	if f.paths == nil {
		return nil
	}
	h = min(h, pathLines)
	var out []string
	if p := f.paths; p.typed == f.raw() {
		show, more := p.got.Names, p.got.More
		if len(show) > h || more > 0 {
			show = show[:max(0, min(len(show), h-1))]
			more += len(p.got.Names) - len(show)
		}
		for _, n := range show {
			out = append(out, l.dim.Render(cut("  "+n, w, "…")))
		}
		if more > 0 && h > 0 {
			out = append(out, l.dim.Render("  and "+itoa(more)+" more"))
		}
	}
	return block(out, w, max(0, h))
}
