package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/casefile"
)

// A plan that grows has no end of its own. What is here ends the work when it
// stops leading anywhere, instead of letting it use up the limits.

const (
	mostSteps   = 50 // of one goal
	mostFails   = 6  // things in a row that did not work
	mostWithout = 4  // steps in a row that brought nothing new
)

// progress is what one stretch of work has brought so far.
type progress struct {
	counts  string          // how much the case knew after the last step
	texts   map[string]bool // what tools printed, without what changes each time
	without int             // steps in a row that brought nothing new
	news    bool            // the last step brought something
}

var (
	digits   = regexp.MustCompile(`[0-9]+`)
	ownWords = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_-]{3,}`)
)

// known counts what the case knows. Seeing the same port again adds nothing.
func (b *toolbox) known(ctx context.Context) (string, error) {
	c := b.e.Case()
	ports, err := c.Ports(ctx)
	if err != nil {
		return "", err
	}
	about := []string{}
	for _, p := range ports {
		about = append(about, fmt.Sprint(p.Host, p.Port, p.Protocol, p.State, p.Product, p.Version))
	}
	slices.Sort(about)
	pages, err := c.Pages(ctx)
	if err != nil {
		return "", err
	}
	leads, err := c.Leads(ctx)
	if err != nil {
		return "", err
	}
	assets, err := c.Assets(ctx)
	if err != nil {
		return "", err
	}
	found, err := c.Findings(ctx)
	return fmt.Sprint(about, len(pages), len(leads), len(assets), len(found)), err
}

// learned looks at what a step brought, once it is over. It returns what to tell
// the model if nothing new came for a while.
func (b *toolbox) learned(ctx context.Context, step casefile.Step) (string, error) {
	now, err := b.known(ctx)
	if err != nil {
		return "", err
	}
	b.progress.news = now != b.progress.counts
	b.progress.counts = now
	for _, n := range step.Evidence {
		content, err := b.e.Content(ctx, n)
		if err != nil {
			return "", err
		}
		if content.Facts != nil { // counted above
			continue
		}
		record, err := b.e.Case().Evidence(ctx, n)
		if err != nil {
			return "", err
		}
		made, err := b.e.Case().Action(ctx, record.Action)
		if err != nil {
			return "", err
		}
		// A page that repeats the address it was asked for says nothing new.
		text := content.Text
		for _, w := range ownWords.FindAllString(made.Command, -1) {
			text = strings.ReplaceAll(text, w, "")
		}
		if text = strings.Join(strings.Fields(digits.ReplaceAllString(text, "")), " "); text == "" {
			continue
		}
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
		if b.progress.texts == nil {
			b.progress.texts = map[string]bool{}
		}
		b.progress.news = b.progress.news || !b.progress.texts[key]
		b.progress.texts[key] = true
	}
	switch {
	case b.progress.news:
		b.progress.without = 0
	case b.chose: // somebody is there and steers, so the next step has something to go on
	default:
		b.progress.without++
	}
	if b.progress.without == mostWithout-1 {
		return fmt.Sprintf(" The last %d steps brought nothing new. If the next one does not either, the work stops. If nothing sensible is left, call finish_goal.", mostWithout-1), nil
	}
	return "", nil
}

// stepTools only say where the work is, so they neither count as something that
// worked nor as the same thing again.
var stepTools = []string{"next_step", "finish_step"}

// actTool reports whether a tool can reach a target.
func actTool(name string) bool {
	return slices.Contains([]string{"run_action", "shell", "use_server_tool"}, name)
}

var changing = regexp.MustCompile(`\bE-[0-9]+\b|\b[0-9]+ (?:min|h|days) ago\b`)

// circles notices when nothing new happens.
func (r *run) circles(x casefile.ToolCall) error {
	acts, failed := actTool(x.Tool), x.State == casefile.CallFailed
	switch {
	case failed:
		r.fails++
		if acts {
			r.undone++
		}
	case acts:
		r.fails, r.undone = 0, 0
	case !slices.Contains(stepTools, x.Tool):
		r.fails = 0 // reading works, but it does not make a refused action run
	}
	if max(r.fails, r.undone) == mostFails {
		return pause("six things in a row did not work. The last one: %s", oneLine(x.Result))
	}
	if x.Tool == "finish_step" && !failed {
		if r.box.progress.without >= mostWithout {
			return pause("the last %d steps brought nothing new", mostWithout)
		}
		if r.box.progress.news { // then looking at the same list again makes sense
			clear(r.seen)
		}
		return nil
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(x.Tool+"\x00"+eachText(x.Input, strings.TrimSpace)+"\x00"+changing.ReplaceAllString(x.Result, ""))))
	if r.seen[key]++; r.seen[key] == 3 {
		return pause("the agent did the same thing three times with the same result: %s", x.Tool)
	}
	return nil
}

// idle decides what it means that the model only wrote something.
func (r *run) idle(nudged string) (string, error) {
	switch {
	case r.phase != works:
		return "", ended{}
	case nudged != "" && r.alone():
		return "", pause("the agent stopped before it said that the goal is met")
	case nudged != "":
		return "", ended{casefile.JobPaused, Asked}
	case r.alone():
		return "The operator is away and cannot answer now. If the goal is not met and the brief allows something useful, go on with next_step. If not, call finish_goal. Use a tool now.", nil
	}
	return "The goal is still open. If you can go on, use a tool now: next_step, or finish_step for the one that is open. If the goal is met or nothing sensible is left, call finish_goal. If you need the operator, write your question once more.", nil
}
