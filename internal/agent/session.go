package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/providers"
)

// AI is the service that is used, with its key, so that the key can be hidden.
type AI struct {
	providers.Provider
	Model Model
	Key   string
}

// Name says which model of which service reads a chat.
func (a AI) Name() string { return a.Provider.Host() + " " + a.Provider.Model }

// Settings are the operator's choices about the agent.
type Settings struct {
	Style   string // one of Styles
	Aliases bool   // replace names, such as 10.0.0.5 with HOST-1
	ShareAt bool   // share evidence and files without asking first
	Teach   Teach  // in Learn mode
}

// Options is what an Agent needs. It cannot change any of it.
type Options struct {
	Engine   *engine.Engine
	AI       func() (AI, error)
	Ledger   *providers.Ledger
	Mode     func() action.Mode
	Settings func() Settings
	Changed  func() // something new can be shown
	Skills   Skills // may be nil
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error // before trying again
}

// Skills are the guides the agent can read.
type Skills interface {
	// List has a line for each skill that is switched on.
	List() string
	Read(name string) (string, error)
}

// Agent works on one thing at a time in one workspace.
type Agent struct {
	o  Options
	wg sync.WaitGroup

	mu     sync.Mutex
	closed bool
	now    *run
	last   View // how the last work ended
}

type phase int

const (
	talks phase = iota
	makesPlan
	works
)

// View is what the screen shows of the agent.
type View struct {
	Busy    bool
	Target  string // of the chat it works in
	Job     int64
	Plans   bool // it writes a plan
	Since   time.Time
	Text    string    // what it is writing
	Doing   string    // the tool it uses
	Card    *Card     // the step it asked for
	Sharing *Share    // what it wants to read
	Until   time.Time // it waits for the testing hours until then
	Note    string    // such as a limit that is near
	Problem string    // why the last work stopped
}

// Errors a screen has an answer to.
var (
	ErrWorking    = errors.New("the agent is still working. Stop it first, or wait")
	ErrOtherAI    = errors.New("another AI has read this chat until now. Say what the new one may see")
	ErrMode       = errors.New("the agent works on goals only in Assist and Autonomous mode")
	ErrNeedsBrief = errors.New("this goal was set in Assist mode, so it has no brief. Go on in Assist, or end it and write a brief")
	ErrOtherGoal  = errors.New("there is already a goal. Finish it or end it first")
	ErrClosed     = errors.New("closing Rogue stopped the agent")
	errStopped    = errors.New("you stopped it")
	errPaused     = errors.New("you paused it")
)

// Asked is why a job stands still when the agent wants an answer. The answer
// lets it go on.
const Asked = "the agent has a question for you"

// New makes the agent of a workspace. What was running when Rogue closed is
// marked as interrupted, and waits for the operator.
func New(ctx context.Context, o Options) (*Agent, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Changed == nil {
		o.Changed = func() {}
	}
	if o.Sleep == nil {
		o.Sleep = func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		}
	}
	return &Agent{o: o}, o.Engine.Case().InterruptJobs(ctx)
}

func (a *Agent) c() *casefile.Case { return a.o.Engine.Case() }

// Goal is the one goal that has not ended, or nil.
func (a *Agent) Goal(ctx context.Context) (*casefile.GoalJob, error) {
	list, err := a.c().Jobs(ctx)
	if err != nil {
		return nil, err
	}
	for _, j := range list {
		if !j.State.Ended() {
			j, err := a.c().Job(ctx, j.ID)
			return &j, err
		}
	}
	return nil, nil
}

// Say gives the agent a message. If it is working in this chat, it reads the
// message before its next step.
func (a *Agent) Say(ctx context.Context, target, words string) error {
	if words = strings.TrimSpace(words); words == "" {
		return errors.New("type a message first")
	}
	chat, err := a.c().OpenChat(ctx, target)
	if err != nil {
		return err
	}
	if err := a.steer(ctx, chat, words); !errors.Is(err, errIdle) {
		return err
	}
	goal, err := a.Goal(ctx)
	if err != nil {
		return err
	}
	r := &run{a: a, chat: chat, phase: talks}
	if goal != nil && goal.Chat == chat.ID && a.mayWorkOn(*goal) == nil {
		switch {
		case goal.State == casefile.JobDraft:
			r.phase, r.job = makesPlan, goal.ID
		case goal.State == casefile.JobPaused && goal.Reason == Asked:
			r.phase, r.job = works, goal.ID
		}
	}
	return a.start(ctx, r, words)
}

var errIdle = errors.New("the agent does nothing now")

// steer adds a message to the work that is going on.
func (a *Agent) steer(ctx context.Context, chat casefile.Chat, words string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.now == nil:
		return errIdle
	case a.now.chat.ID != chat.ID:
		return ErrWorking
	}
	if err := a.c().AddTurn(ctx, chat.ID, &casefile.Turn{Role: casefile.ByOperator, Text: words, Job: a.now.job}); err != nil {
		return err
	}
	a.now.news = true
	return nil
}

// SetGoal lets the agent write a plan for a goal. It only reads until the plan
// is approved.
func (a *Agent) SetGoal(ctx context.Context, target, goal string) error {
	if a.o.Mode() != action.Assist {
		return ErrMode
	}
	return a.newGoal(ctx, target, casefile.GoalJob{Goal: goal, Mode: string(action.Assist)})
}

// SetBrief does the same for work that nobody watches. The brief is what the
// operator just approved.
func (a *Agent) SetBrief(ctx context.Context, target, goal string, b casefile.Brief, l casefile.Limits) error {
	if a.o.Mode() != action.Autonomous {
		return ErrMode
	}
	if err := a.o.Engine.CanWorkAlone(); err != nil {
		return err
	}
	return a.newGoal(ctx, target, casefile.GoalJob{Goal: goal, Mode: casefile.Autonomous, Brief: &b, Limits: l})
}

// ChangeBrief gives the goal another brief, or approves the same one for a scope
// that changed. The agent stands still until it is told to go on.
func (a *Agent) ChangeBrief(ctx context.Context, b casefile.Brief, l casefile.Limits) error {
	if err := a.Stop(ctx); err != nil {
		return err
	}
	g, err := a.Goal(ctx)
	if err != nil {
		return err
	}
	if g == nil {
		return errNoGoal
	}
	return a.c().ChangeBrief(ctx, casefile.ByOperator, g.ID, b, l)
}

// ScopeChanged stops work that was approved for another scope.
func (a *Agent) ScopeChanged(ctx context.Context) error {
	a.mu.Lock()
	alone := a.now != nil && a.now.alone()
	a.mu.Unlock()
	if !alone {
		return nil
	}
	return a.halt(ctx, casefile.ErrScopeMoved)
}

func (a *Agent) newGoal(ctx context.Context, target string, j casefile.GoalJob) error {
	if a.busy() {
		return ErrWorking
	}
	if g, err := a.Goal(ctx); err != nil {
		return err
	} else if g != nil {
		return ErrOtherGoal
	}
	ai, err := a.o.AI()
	if err != nil {
		return err
	}
	chat, err := a.c().OpenChat(ctx, target)
	if err != nil {
		return err
	}
	if err := a.reader(ctx, &chat, ai); err != nil {
		return err
	}
	j.Chat, j.Goal = chat.ID, strings.TrimSpace(j.Goal)
	if j.Brief == nil {
		j.Limits = usual(ai)
	} else if ai.Priced && j.Limits.Dollars <= 0 || !ai.Priced && j.Limits.Tokens <= 0 {
		return errors.New("the brief needs a limit for this AI. Choose how much it may use")
	}
	id, err := a.c().AddJob(ctx, casefile.ByOperator, j)
	if err != nil {
		return err
	}
	return a.start(ctx, &run{a: a, chat: chat, phase: makesPlan, job: id}, j.Goal)
}

const (
	usualSteps = 100
	usualTime  = 2 * time.Hour
)

// usual is what one goal, or one question, may use.
func usual(ai AI) casefile.Limits {
	l := casefile.Limits{Steps: usualSteps, Time: usualTime}
	if ai.Priced {
		l.Dollars = ai.JobLimit
	} else {
		l.Tokens = ai.JobTokens
	}
	return l
}

// Approve starts the work on a plan. Seen is the plan the operator looked at.
func (a *Agent) Approve(ctx context.Context, seen []casefile.Step) error {
	g, err := a.waiting(ctx)
	if err != nil {
		return err
	}
	if g.State != casefile.JobDraft {
		return casefile.ErrWrongState
	}
	if err := a.c().ApprovePlan(ctx, casefile.ByOperator, g.ID, seen); err != nil {
		return err
	}
	return a.resume(ctx, g, "I approve the plan. Start.")
}

// Resume goes on with a goal that stands still. With more, it may use as much
// again as it could at first.
func (a *Agent) Resume(ctx context.Context, more bool) error {
	g, err := a.waiting(ctx)
	if err != nil {
		return err
	}
	if g.State == casefile.JobDraft {
		return casefile.ErrWrongState
	}
	if more {
		ai, err := a.o.AI()
		if err != nil {
			return err
		}
		if err := a.c().RaiseLimits(ctx, casefile.ByOperator, g.ID, usual(ai)); err != nil {
			return err
		}
	}
	return a.resume(ctx, g, "Go on with the plan.")
}

func (a *Agent) resume(ctx context.Context, g casefile.GoalJob, words string) error {
	chats, err := a.c().Chats(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(chats, func(c casefile.Chat) bool { return c.ID == g.Chat })
	if i < 0 {
		return errors.New("the chat of this goal was deleted. End the goal and set a new one")
	}
	return a.start(ctx, &run{a: a, chat: chats[i], phase: works, job: g.ID}, words)
}

var errNoGoal = errors.New("there is no goal")

// mayWorkOn reports whether the mode suits a goal. One that has a brief may also
// go on in Assist, where the operator sees each step.
func (a *Agent) mayWorkOn(g casefile.GoalJob) error {
	switch a.o.Mode() {
	case action.Assist:
		return nil
	case action.Autonomous:
		if g.Mode != casefile.Autonomous {
			return ErrNeedsBrief
		}
		return nil
	}
	return ErrMode
}

// waiting is the goal, if the agent is not working.
func (a *Agent) waiting(ctx context.Context) (casefile.GoalJob, error) {
	if a.busy() {
		return casefile.GoalJob{}, ErrWorking
	}
	g, err := a.Goal(ctx)
	if err == nil && g == nil {
		err = errNoGoal
	}
	if err == nil {
		err = a.mayWorkOn(*g)
	}
	if err != nil {
		return casefile.GoalJob{}, err
	}
	return *g, nil
}

// ChangePlan saves the operator's own version of the plan.
func (a *Agent) ChangePlan(ctx context.Context, plan []casefile.Step) error {
	g, err := a.waiting(ctx)
	if err != nil {
		return err
	}
	return a.c().SetPlan(ctx, casefile.ByOperator, g.ID, plan, "changed by you")
}

// EndGoal gives up a goal. What was found stays in the case.
func (a *Agent) EndGoal(ctx context.Context) error {
	if err := a.Stop(ctx); err != nil {
		return err
	}
	g, err := a.Goal(ctx)
	if err != nil || g == nil {
		return err
	}
	return a.c().MoveJob(ctx, casefile.ByOperator, g.ID, casefile.JobStopped, errStopped.Error())
}

// reader makes sure that the AI may read a chat.
func (a *Agent) reader(ctx context.Context, chat *casefile.Chat, ai AI) error {
	if chat.AI == ai.Name() {
		return nil
	}
	if chat.AI != "" {
		return ErrOtherAI
	}
	chat.AI = ai.Name()
	return a.c().ShareChat(ctx, casefile.ByOperator, chat.ID, ai.Name(), 0)
}

// ShareChat lets the AI that is chosen now read a chat: all of it, or only what
// is said from now on.
func (a *Agent) ShareChat(ctx context.Context, target string, earlier bool) error {
	if a.busy() {
		return ErrWorking
	}
	ai, err := a.o.AI()
	if err != nil {
		return err
	}
	chat, err := a.c().OpenChat(ctx, target)
	if err != nil {
		return err
	}
	from := chat.From
	if !earlier {
		turns, err := a.c().Turns(ctx, chat.ID)
		if err != nil {
			return err
		}
		if len(turns) > 0 {
			from = turns[len(turns)-1].ID + 1
		}
	}
	return a.c().ShareChat(ctx, casefile.ByOperator, chat.ID, ai.Name(), from)
}

func (a *Agent) start(ctx context.Context, r *run, words string) error {
	ai, err := a.o.AI()
	if err != nil {
		return err
	}
	if err := a.reader(ctx, &r.chat, ai); err != nil {
		return err
	}
	r.mode = a.o.Mode()
	if r.alone() {
		if err := a.o.Engine.CanWorkAlone(); err != nil {
			return err
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return ErrClosed
	}
	if a.now != nil {
		return ErrWorking
	}
	if r.phase == works {
		if err := a.c().MoveJob(ctx, casefile.ByOperator, r.job, casefile.JobRunning, ""); err != nil {
			return err
		}
	}
	if err := a.c().AddTurn(ctx, r.chat.ID, &casefile.Turn{Role: casefile.ByOperator, Text: words, Job: r.job}); err != nil {
		return err
	}
	var work context.Context
	work, r.stop = context.WithCancelCause(context.WithoutCancel(ctx))
	r.begin(ai, r.mode)
	a.now, a.last = r, View{}
	a.wg.Go(func() {
		problem := r.work(work)
		r.stop(nil)
		a.mu.Lock()
		a.last = View{Target: r.chat.Target, Job: r.job, Note: r.view.Note, Problem: problem}
		a.now = nil
		close(r.done)
		a.mu.Unlock()
		a.o.Changed()
	})
	return nil
}

func (a *Agent) busy() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.now != nil
}

// View is what the agent does now.
func (a *Agent) View() View {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.now == nil {
		return a.last
	}
	return a.now.view
}

// Stop ends what the agent does and waits until it has. A goal then stands
// still. A tool it started is stopped too.
func (a *Agent) Stop(ctx context.Context) error { return a.halt(ctx, errPaused) }

func (a *Agent) halt(ctx context.Context, why error) error {
	a.mu.Lock()
	r := a.now
	a.mu.Unlock()
	if r == nil {
		return nil
	}
	r.stop(why)
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops the agent. It must come before the engine closes.
func (a *Agent) Close() error {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	err := a.halt(context.Background(), ErrClosed)
	a.wg.Wait()
	return err
}

// Wait returns once the agent is idle.
func (a *Agent) Wait(ctx context.Context) error {
	a.mu.Lock()
	r := a.now
	a.mu.Unlock()
	if r == nil {
		return nil
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Answer says whether the agent may read what it asked for. With always, it may
// read the same thing in this chat from now on, also other parts of it.
func (a *Agent) Answer(shown *Share, yes, always bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.now == nil || shown == nil || a.now.view.Sharing != shown {
		return errors.New("the agent no longer asks for this")
	}
	a.now.view.Sharing = nil
	a.now.answer <- shareAnswer{yes, always} // it has room for one
	return nil
}

// Real puts the real names back into something the agent wrote.
func (a *Agent) Real(ctx context.Context, text string) (string, error) {
	names, err := a.c().Aliases(ctx)
	return RealNames(text, names), err
}

// Preview is what the AI would be sent if the operator said something in a chat
// now. Nothing is sent.
func (a *Agent) Preview(ctx context.Context, target string) (string, error) {
	ai, err := a.o.AI()
	if err != nil {
		ai = AI{} // the preview also works before there is a key
	}
	chat, err := a.c().OpenChat(ctx, target)
	if err != nil {
		return "", err
	}
	r := &run{a: a, chat: chat, phase: talks}
	r.begin(ai, a.o.Mode())
	if r.box.f, err = r.filter(ctx, ai); err != nil {
		return "", err
	}
	messages, _, _, err := r.messages(ctx, "")
	if err != nil {
		return "", err
	}
	var to paper
	_, err = clean{&to, func(ctx context.Context) (*Filter, error) { return r.filter(ctx, ai) }}.Send(ctx, Request{Messages: messages}, nil)
	return to.String(), err
}

// paper writes down a request instead of sending it.
type paper struct{ strings.Builder }

func (p *paper) Send(_ context.Context, q Request, _ func(string)) (Reply, error) {
	for _, m := range q.Messages {
		if m.Text != "" {
			p.WriteString("[" + string(m.Role) + "]\n" + m.Text + "\n\n")
		}
		for _, c := range m.Calls {
			p.WriteString("[asks for " + c.Tool + "] " + c.Input + "\n\n")
		}
		for _, x := range m.Results {
			p.WriteString("[result]\n" + x.Text + "\n\n")
		}
	}
	return Reply{}, nil
}

// SeeEvidence is what the AI would be sent if it read all of one evidence. The
// real tool makes the text, so this cannot differ from it.
func (a *Agent) SeeEvidence(ctx context.Context, id string) (string, error) {
	ai, err := a.o.AI()
	if err != nil {
		ai = AI{}
	}
	f, err := NewFilter(ctx, a.o.Engine, ai.Key, a.o.Settings().Aliases)
	if err != nil {
		return "", err
	}
	b := &toolbox{e: a.o.Engine, f: f, now: a.o.Now, share: func(context.Context, Share) (bool, error) { return true, nil }}
	text, err := b.getEvidence(ctx, args{"id": id})
	var no refused
	if errors.As(err, &no) {
		return no.Error(), nil
	}
	return text, errors.Join(err, f.Err())
}
