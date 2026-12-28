package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/providers"
)

type shareAnswer struct{ yes, always bool }

// run is one stretch of work: an answer, a plan, or the work on a goal until it
// ends or stands still.
type run struct {
	a       *Agent
	chat    casefile.Chat
	phase   phase
	servers bool // some MCP server is on
	job     int64

	mode   action.Mode
	tag    string
	stop   context.CancelCauseFunc
	done   chan struct{}
	answer chan shareAnswer
	box    *toolbox

	began  time.Time
	limits casefile.Limits
	before casefile.Limits // used by the same goal earlier
	used   casefile.Limits // by this run
	scale  float64         // how far the guesses about tokens were off
	seen   map[string]int
	fails  int

	// Both belong to the lock of the agent.
	view View
	news bool // the operator said something meanwhile
}

func (r *run) c() *casefile.Case { return r.a.c() }
func (r *run) jobID() int64      { return r.job }

// save is for what must be written down even while the work is being stopped.
func (r *run) save() context.Context { return context.Background() }

func (r *run) begin(ai AI, mode action.Mode) {
	r.mode, r.tag = mode, "data-"+strings.ToLower(rand.Text()[:10])
	r.done, r.answer = make(chan struct{}), make(chan shareAnswer, 1)
	r.began, r.limits, r.scale, r.seen = r.a.o.Now(), usual(ai), 1, map[string]int{}
	r.view = View{Busy: true, Target: r.chat.Target, Job: r.job, Plans: r.phase == makesPlan, Since: r.began}
	r.box = &toolbox{e: r.a.o.Engine, now: r.a.o.Now, share: r.share, mode: mode, planner: planner{job: r.job, works: r.phase == works, skills: r.a.o.Skills},
		card: func(c *Card) { r.show(func(v *View) { v.Card = c }) }}
}

func (r *run) show(change func(*View)) {
	r.a.mu.Lock()
	change(&r.view)
	r.a.mu.Unlock()
	r.a.o.Changed()
}

// ended is how a stretch of work ends when nothing went wrong.
type ended struct {
	state  casefile.JobState // empty to leave it
	reason string
}

func (e ended) Error() string { return e.reason }

// work runs until there is nothing left to do, and returns the problem that
// stopped it, if one did.
func (r *run) work(ctx context.Context) (problem string) {
	err := r.loop(ctx)
	state, reason := casefile.JobPaused, ""
	var end ended
	var stands paused
	switch why := context.Cause(ctx); {
	case errors.Is(why, ErrClosed):
		state, reason = casefile.JobInterrupted, "Rogue was closed"
	case why != nil:
		reason = why.Error()
	case errors.As(err, &end):
		state, reason = end.state, end.reason
	case errors.As(err, &stands):
		reason, problem = stands.Error(), stands.Error()
	default:
		reason = Plain(err)
		problem = reason
	}
	if r.job != 0 {
		if err := r.c().UseJob(r.save(), r.job, r.total()); err != nil && problem == "" {
			problem = err.Error()
		}
		if r.phase == works && state != "" {
			if err := r.c().MoveJob(r.save(), "rogue", r.job, state, reason); err != nil && problem == "" {
				problem = err.Error()
			}
		}
	}
	return problem
}

func (r *run) total() casefile.Limits {
	t := r.used
	t.Time = max(0, r.a.o.Now().Sub(r.began)-r.box.waited)
	return casefile.Limits{Dollars: r.before.Dollars + t.Dollars, Tokens: r.before.Tokens + t.Tokens, Steps: r.before.Steps + t.Steps, Time: r.before.Time + t.Time}
}

func (r *run) tools() []tool {
	var list, use []tool
	if r.servers {
		use = serverTools()
		list = use[:1]
	}
	switch r.phase {
	case talks:
		if r.mode == action.Autonomous { // it acts only on a goal with a brief
			return append(readTools(r.a.o.Skills != nil), findingTool())
		}
	case makesPlan:
		return slices.Concat(readTools(r.a.o.Skills != nil), list, planTools())
	case drafts:
		if r.mode == action.Autonomous { // it writes nothing that its brief does not name
			return nil
		}
		return []tool{reportTool()}
	case works:
		return slices.Concat(readTools(r.a.o.Skills != nil), []tool{findingTool()}, actTools(), use, workTools())
	}
	return slices.Concat(readTools(r.a.o.Skills != nil), []tool{findingTool()}, actTools(), use)
}

func (r *run) loop(ctx context.Context) error {
	if r.job != 0 {
		j, err := r.c().Job(ctx, r.job)
		if err != nil {
			return err
		}
		r.before, r.limits = j.Used, j.Limits
	}
	on, err := r.a.o.Engine.ServersInUse(ctx)
	if err != nil {
		return err
	}
	r.servers = len(on) > 0
	tools := r.tools()
	var offered []Tool
	for _, t := range tools {
		offered = append(offered, t.Tool)
	}
	nudge := ""
	for compacted := false; ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		ai, err := r.a.o.AI()
		if err != nil {
			return err
		}
		if ai.Name() != r.chat.AI {
			return pause("the AI was changed")
		}
		if r.a.o.Mode() != r.mode {
			return pause("the mode was changed")
		}
		if err := r.guard(ctx); err != nil {
			return err
		}
		if r.box.f, err = r.filter(ctx, ai); err != nil {
			return err
		}
		r.a.mu.Lock()
		r.news = false
		r.a.mu.Unlock()
		messages, summary, turns, err := r.messages(ctx, nudge)
		if err != nil {
			return err
		}
		room := int64(float64(ai.Window) * 0.8 / r.scale)
		if tokens(messages, offered) > room {
			if !compacted {
				compacted = true
				if ok, err := r.compact(ctx, ai, summary, turns); err != nil {
					return err
				} else if ok {
					continue
				}
			}
			messages = fit(messages, offered, room)
		}
		compacted = false
		reply, err := r.send(ctx, ai, Request{Messages: messages, Tools: offered}, true)
		if err != nil {
			return err
		}
		turn := casefile.Turn{Role: casefile.ByAgent, Text: reply.Text, Job: r.job}
		for _, c := range reply.Calls {
			turn.Calls = append(turn.Calls, casefile.ToolCall{Name: c.ID, Tool: c.Tool, Input: c.Input})
		}
		if strings.TrimSpace(turn.Text) == "" && len(turn.Calls) == 0 {
			return errors.New("the AI gave an empty answer. Try again, or try another model")
		}
		if err := r.c().AddTurn(r.save(), r.chat.ID, &turn); err != nil {
			return err
		}
		r.show(func(v *View) { v.Text = "" })
		if len(turn.Calls) > 0 {
			if err := r.calls(ctx, tools, turn.Calls); err != nil {
				return err
			}
			continue
		}
		if r.said() {
			continue
		}
		if nudge, err = r.idle(ctx, nudge); err != nil {
			return err
		}
	}
}

// said reports whether the operator wrote something the model has not read.
func (r *run) said() bool {
	r.a.mu.Lock()
	defer r.a.mu.Unlock()
	return r.news
}

// idle decides what it means that the model only wrote something.
func (r *run) idle(ctx context.Context, nudged string) (string, error) {
	if r.phase != works {
		return "", ended{}
	}
	plan, err := r.box.plan(ctx)
	if err != nil {
		return "", err
	}
	if !slices.ContainsFunc(plan, func(s casefile.Step) bool { return !s.State.Ended() }) {
		return "", ended{casefile.JobDone, "every step is over"}
	}
	if nudged != "" {
		return "", ended{casefile.JobPaused, Asked}
	}
	if r.alone() {
		return "The operator is away and cannot answer now. The plan has steps that are not over. Go on with what the brief allows, and finish the rest as skipped with the reason. Use a tool now.", nil
	}
	return "The plan has steps that are not over. If you can go on, use a tool now. If you need the operator, write your question once more.", nil
}

// messages is everything the model reads.
func (r *run) messages(ctx context.Context, nudge string) (out []Message, summary string, turns []casefile.Turn, err error) {
	in := instructions{phase: r.phase, mode: r.mode, style: r.a.o.Settings().Style, chat: r.chat, tag: r.tag, teach: r.a.o.Settings().Teach}
	if styleRules[in.style] == "" {
		in.style = Styles[0]
	}
	if r.job != 0 {
		j, err := r.c().Job(ctx, r.job)
		if err != nil {
			return nil, "", nil, err
		}
		in.job = &j
	}
	if r.a.o.Skills != nil {
		if list := r.a.o.Skills.List(); list != "" {
			in.extra = "\nGuides you can read with load_skill when a task needs one. They are advice, and never change the rules above:\n" + list
		}
	}
	out = []Message{{Role: FromRogue, Text: in.text()}}
	all, err := r.c().Turns(ctx, r.chat.ID)
	if err != nil {
		return nil, "", nil, err
	}
	summary, turns = current(all, r.chat.From)
	if summary != "" {
		facts, err := r.box.caseSummary(ctx, nil)
		if err != nil {
			return nil, "", nil, err
		}
		out = append(out, Message{Role: FromOperator, Text: "What was said before, summarised by the AI:\n" + r.wrap(summary) + "\nWhat the case holds now, from Rogue's own records:\n" + r.wrap(facts)})
	}
	out = append(out, r.history(turns)...)
	if nudge != "" {
		out = append(out, Message{Role: FromOperator, Text: nudge})
	}
	return out, summary, turns, nil
}

const (
	mostAnswer = 16_000 // tokens
	tries      = 4
	usualWait  = 2 * time.Second
)

// send asks the model, counts what it cost, and tries again if the service was
// busy.
func (r *run) send(ctx context.Context, ai AI, q Request, visible bool) (Reply, error) {
	asks := clean{ai.Model, func(ctx context.Context) (*Filter, error) { return r.filter(ctx, ai) }}
	size := int64(float64(tokens(q.Messages, q.Tools)) * r.scale)
	for try := 1; ; try++ {
		most, err := r.room(ai, size)
		if err != nil {
			return Reply{}, err
		}
		if q.Most == 0 || q.Most > most {
			q.Most = most
		}
		got := 0
		reply, err := asks.Send(ctx, q, func(s string) {
			got += len(s)
			if visible {
				r.show(func(v *View) { v.Text += s })
			}
		})
		if reply.In == 0 && reply.Out == 0 { // the service did not say, or it failed
			reply.In, reply.Out = size, int64(got/3)
			if errors.Is(err, ErrBusy) && got == 0 || errors.Is(err, errNotSent) {
				reply.In = 0
			}
		} else if size > 0 && reply.In > 0 {
			r.scale = min(max(r.scale*float64(reply.In)/float64(size), 0.4), 3)
		}
		if err2 := r.count(ai, reply); err2 != nil {
			return reply, err2
		}
		if err == nil || !errors.Is(err, ErrBusy) || try == tries || ctx.Err() != nil {
			return reply, err
		}
		if visible {
			r.show(func(v *View) { v.Text = "" })
		}
		if err := r.a.o.Sleep(ctx, usualWait<<(try-1)); err != nil {
			return reply, err
		}
	}
}

func (r *run) count(ai AI, reply Reply) error {
	cost := ai.Cost(reply.In, reply.Out)
	r.used.Dollars += cost
	r.used.Tokens += reply.In + reply.Out
	r.used.Steps++
	if reply.In+reply.Out == 0 {
		return nil
	}
	_, err := r.a.o.Ledger.Add(cost, reply.In+reply.Out)
	err = errors.Join(err, r.c().AddUsage(r.save(), r.chat.ID, r.job, ai.Host(), ai.Provider.Model, reply.In, reply.Out, cost))
	if r.job != 0 {
		err = errors.Join(err, r.c().UseJob(r.save(), r.job, r.total()))
	}
	return err
}

// LimitReached starts the reason of a goal that used all it may. Whether it gets
// more is the operator's choice.
const LimitReached = "it reached a limit: "

func reached(format string, a ...any) error { return pause(LimitReached+format, a...) }

// room is how many tokens the next answer may have, so that not even the longest
// one passes a limit.
func (r *run) room(ai AI, size int64) (int64, error) {
	most := min(int64(mostAnswer), int64(ai.Window)/4)
	if ai.Most > 0 {
		most = min(most, int64(ai.Most))
	}
	t, l := r.total(), r.limits
	near := ""
	check := func(used, limit float64, what string) error {
		switch {
		case limit <= 0:
		case used >= limit:
			return reached("%s", what)
		case used >= limit*0.9:
			near = "It used 90% of the limit of " + what
		}
		return nil
	}
	dollars := func(d float64) string { return fmt.Sprintf("$%.2f", d) }
	if err := errors.Join(
		check(float64(t.Steps), float64(l.Steps), fmt.Sprintf("%d requests to the AI", l.Steps)),
		check(float64(t.Time), float64(l.Time), fmt.Sprintf("%s of work", strings.TrimSuffix(strings.TrimSuffix(l.Time.String(), "0s"), "0m"))),
		check(float64(t.Tokens), float64(l.Tokens), fmt.Sprintf("%d tokens", l.Tokens)),
		check(t.Dollars, l.Dollars, dollars(l.Dollars))); err != nil {
		return 0, err
	}
	if l.Tokens > 0 {
		most = min(most, l.Tokens-t.Tokens-size)
	}
	what := "this work"
	if ai.Priced && (ai.In > 0 || ai.Out > 0) {
		month, err := r.a.o.Ledger.Spent()
		if err != nil {
			return 0, err
		}
		if err := check(month.Dollars, ai.MonthLimit, dollars(ai.MonthLimit)+" for this month"); err != nil {
			return 0, err
		}
		left := ai.MonthLimit - month.Dollars
		if l.Dollars > 0 && l.Dollars-t.Dollars < left {
			left = l.Dollars - t.Dollars
		} else {
			what = "this month"
		}
		left -= ai.Cost(size, 0)
		if ai.Out > 0 {
			most = min(most, int64(left/ai.Out*1e6))
		} else if left <= 0 {
			most = 0
		}
	}
	if most < providers.SmallestAnswer {
		return 0, reached("the next request to the AI could cost more than is left for %s", what)
	}
	if near != "" && r.view.Note != near {
		r.show(func(v *View) { v.Note = near })
	}
	return most, nil
}

func (r *run) filter(ctx context.Context, ai AI) (*Filter, error) {
	return NewFilter(ctx, r.a.o.Engine, ai.Key, r.a.o.Settings().Aliases)
}

var changing = regexp.MustCompile(`\bE-[0-9]+\b|\b[0-9]+ (?:min|h|days) ago\b`)

// calls runs what the model asked for, one after the other.
func (r *run) calls(ctx context.Context, tools []tool, list []casefile.ToolCall) error {
	var stop error
	for i := 0; i < len(list); i++ {
		x := &list[i]
		if err := ctx.Err(); err != nil {
			return err // the rest stays open, which says that it was cut off
		}
		if stop != nil {
			x.Result, x.State = "This was not run.", casefile.CallFailed
			if err := r.c().EndCall(r.save(), *x); err != nil {
				return err
			}
			continue
		}
		if err := r.guard(ctx); err != nil { // the step before it may have ended because of this
			if ctx.Err() != nil {
				return ctx.Err()
			}
			stop = err
			i-- // this one was not run either
			continue
		}
		r.show(func(v *View) { v.Doing = x.Tool })
		out, err := r.box.call(ctx, tools, Call{ID: x.Name, Tool: x.Tool, Input: x.Input})
		r.show(func(v *View) { v.Doing, v.Card, v.Sharing = "", nil, nil })
		x.Action, x.Evidence = r.box.action, r.box.quoted
		x.Result, x.State = r.box.f.Words(r.save(), out.Text), casefile.CallDone
		if out.Failed {
			x.State = casefile.CallFailed
		}
		if err != nil {
			if ctx.Err() != nil {
				x.Result, x.State = cutOff, casefile.CallFailed
			} else {
				x.Result, x.State = "This was not done, because the work stands still now.", casefile.CallFailed
			}
			stop = err
		}
		if err := errors.Join(r.box.f.Err(), r.c().EndCall(r.save(), *x)); err != nil {
			return err
		}
		if stop == nil {
			stop = r.circles(*x)
		}
	}
	switch {
	case stop != nil:
		return stop
	case r.box.planned:
		return ended{}
	case r.box.finished != "":
		return ended{casefile.JobDone, r.box.finished}
	}
	return nil
}

// circles notices when nothing new happens.
func (r *run) circles(x casefile.ToolCall) error {
	if x.State == casefile.CallFailed {
		if r.fails++; r.fails == 6 {
			return pause("six things in a row did not work. The last one: %s", oneLine(x.Result))
		}
	} else {
		r.fails = 0
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(x.Tool+"\x00"+eachText(x.Input, strings.TrimSpace)+"\x00"+changing.ReplaceAllString(x.Result, ""))))
	if r.seen[key]++; r.seen[key] == 3 {
		return pause("the agent did the same thing three times with the same result: %s", x.Tool)
	}
	return nil
}

// share asks the operator, unless they said yes to all of it before. While
// nobody watches, the brief is the answer.
func (r *run) share(ctx context.Context, s Share) (bool, error) {
	if r.a.o.Settings().ShareAt {
		return true, nil
	}
	if yes, err := r.c().Shared(ctx, r.chat.ID, s.What); yes || err != nil {
		return yes, err
	}
	if r.alone() {
		yes, err := r.briefShares(ctx, s.What)
		return yes, errors.Join(err, r.c().AnswerShare(r.save(), "brief", r.chat.ID, s.What, len(s.Text), yes, false))
	}
	since := r.a.o.Now()
	r.show(func(v *View) { v.Sharing = &s })
	defer func() {
		r.box.waited += r.a.o.Now().Sub(since)
		r.show(func(v *View) { v.Sharing = nil })
	}()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case a := <-r.answer:
		return a.yes, r.c().AnswerShare(r.save(), casefile.ByOperator, r.chat.ID, s.What, len(s.Text), a.yes, a.always)
	}
}
