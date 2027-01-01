package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/engine"
	"github.com/xkaper001/rogue/internal/providers"
	"github.com/xkaper001/rogue/internal/scope"
	"github.com/xkaper001/rogue/internal/servers"
	"github.com/xkaper001/rogue/internal/skills"
)

// The modes, in the order people see them.
const (
	Plan  = "Plan"
	Learn = "Learn"
	Auto  = "Auto"
)

const modeSetting = "mode"

// modes are the names that are saved and shown.
var modes = map[string]action.Mode{Plan: action.PlanMode, Learn: action.Learn, Auto: action.AutoMode}

// before are the names that older versions saved, and what they are called now.
var before = map[string]string{"Direct": Plan, "Assist": Plan, "Autonomous": Auto}

// readMode gives the mode for a saved name. Nothing unknown ever works alone.
func readMode(saved string) string {
	if now, ok := before[saved]; ok {
		return now
	}
	if _, ok := modes[saved]; ok {
		return saved
	}
	return Plan
}

// Goal is something the agent works towards, with its plan.
type Goal = casefile.GoalJob

// PlanStep is one step of a plan.
type PlanStep = casefile.Step

// Sharing is a text that the agent wants to read.
type Sharing = agent.Share

// Styles are the ways the agent can answer.
var Styles = agent.Styles

// Errors that a screen has an answer to.
var (
	ErrNoAI        = errors.New("there is no AI yet")
	ErrOtherAI     = agent.ErrOtherAI
	ErrPlanChanged = casefile.ErrOldPlan
)

// AgentView is what the agent does now.
type AgentView struct {
	Busy, Plans bool
	Target      string // of the chat it works in
	Since       time.Time
	Text        string // what it is writing
	Doing       string
	Note        string
	Problem     string // why it stopped
	Step        *AgentStep
	Asks        *Sharing
	Until       time.Time // it waits for the testing hours until then
}

// AgentStep is an action the agent asked for.
type AgentStep struct {
	ID       int64
	Check    Check
	Risk     string
	Why      string // the agent says so. Nothing checks it
	Evidence []string
	Always   bool // "always allow" is possible
	Waits    bool // for the operator
}

// hire makes the agent of a workspace that was just opened.
func (w *Workspace) hire(ctx context.Context) error {
	mode, err := w.e.Case().Setting(ctx, modeSetting)
	if err != nil {
		return err
	}
	w.mode.Store(modes[readMode(mode)])
	w.agentNow.Store(&AgentView{})
	ledger, err := w.a.ledger()
	if err != nil {
		return err
	}
	store, err := w.a.skills()
	if err != nil {
		return err
	}
	w.agent, err = agent.New(ctx, agent.Options{
		Engine: w.e, Ledger: ledger, Skills: store, Changed: w.agentChanged, AI: w.useAI,
		Mode:     func() action.Mode { return w.mode.Load().(action.Mode) },
		Settings: w.agentSettings,
	})
	return err
}

// chosenAI is the service this workspace uses.
func (w *Workspace) chosenAI() (AI, error) {
	list, err := w.a.AIs()
	if err != nil {
		return AI{}, err
	}
	id, err := w.e.Case().Setting(context.Background(), AISetting)
	if err != nil {
		return AI{}, err
	}
	i := slices.IndexFunc(list, func(p AI) bool { return p.ID == id })
	if i < 0 {
		i = slices.IndexFunc(list, func(p AI) bool { return p.Default })
	}
	if i < 0 {
		return AI{}, ErrNoAI
	}
	return list[i], nil
}

func (w *Workspace) useAI() (agent.AI, error) {
	p, err := w.chosenAI()
	if err != nil {
		return agent.AI{}, err
	}
	key, err := p.ReadKey()
	if err != nil {
		return agent.AI{}, err
	}
	m, err := w.a.connect(p)
	return agent.AI{Provider: p, Model: m, Key: key}, err
}

// AgentChoices are the settings about what the agent sees and how it answers.
type AgentChoices struct {
	Style   string
	Aliases bool // names are replaced
	Ask     bool // before evidence is shared
}

// AgentChoices reads the choices.
func (a *App) AgentChoices() (AgentChoices, error) {
	var s settings
	err := readFile(settingsFile, &s)
	if !slices.Contains(Styles, s.Style) {
		s.Style = Styles[0]
	}
	return AgentChoices{s.Style, s.Aliases, !s.ShareAlso}, err
}

// SetAgentChoices saves them.
func (a *App) SetAgentChoices(c AgentChoices) error {
	return a.set(func(s *settings) { s.Style, s.Aliases, s.ShareAlso = c.Style, c.Aliases, !c.Ask })
}

func (a *App) agentSettings() agent.Settings {
	c, err := a.AgentChoices()
	if err != nil { // then the careful ones count
		return agent.Settings{Style: Styles[0], Aliases: true}
	}
	return agent.Settings{Style: c.Style, Aliases: c.Aliases, ShareAt: !c.Ask}
}

// agentChanged is called by the agent. The saved case may have changed too,
// except when only more text arrived.
func (w *Workspace) agentChanged() {
	w.looking.Lock()
	defer w.looking.Unlock()
	v := w.agent.View()
	now := &AgentView{Busy: v.Busy, Plans: v.Plans, Target: v.Target, Since: v.Since, Text: v.Text, Doing: v.Doing, Note: v.Note, Problem: v.Problem, Asks: v.Sharing, Until: v.Until}
	if v.Text != "" && w.a.agentSettings().Aliases {
		if text, err := w.agent.Real(context.Background(), v.Text); err == nil {
			now.Text = text
		}
	}
	if c := v.Card; c != nil {
		now.Step = &AgentStep{ID: c.ID, Check: checkOf(engine.Ask{}, c.Proposal), Risk: string(c.Risk), Why: c.Why, Evidence: c.Evidence, Always: c.Always}
	}
	old := w.agentNow.Swap(now)
	w.mu.Lock()
	if now.Text == "" || old.Text == now.Text {
		w.reload = true
	}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Agent is what the agent does now.
func (w *Workspace) Agent() AgentView {
	v := *w.agentNow.Load()
	if v.Step != nil {
		s := *v.Step
		s.Waits = w.e.Undecided(s.ID)
		v.Step = &s
	}
	return v
}

// Mode is one of the names above.
func (w *Workspace) Mode() string {
	for name, m := range modes {
		if w.mode.Load() == m {
			return name
		}
	}
	return Plan
}

// SetMode changes the mode. An agent that works stops first.
func (w *Workspace) SetMode(ctx context.Context, mode string) error {
	to, ok := modes[mode]
	if !ok {
		return errors.New("there is no mode " + mode)
	}
	if err := w.agent.Stop(ctx); err != nil {
		return err
	}
	if err := w.e.Case().SetSetting(ctx, string(action.Operator), modeSetting, mode); err != nil {
		return err
	}
	w.mode.Store(to)
	return w.told(nil)
}

// told shows at once what the operator's own order started.
func (w *Workspace) told(err error) error {
	w.agentChanged()
	return err
}

// Say sends the agent a message. An empty target means the whole engagement.
func (w *Workspace) Say(ctx context.Context, target, words string) error {
	return w.told(w.agent.Say(ctx, target, words))
}

// SetGoal lets the agent plan. It takes the place of a goal that is still open.
func (w *Workspace) SetGoal(ctx context.Context, target, goal string) error {
	if _, err := w.useAI(); err != nil {
		return err
	}
	if strings.TrimSpace(goal) == "" {
		return errors.New("a goal needs some words")
	}
	if err := w.agent.EndGoal(ctx); err != nil {
		return err
	}
	return w.told(w.agent.SetGoal(ctx, target, goal))
}

// ApprovePlan starts the work. Seen is the goal as it was shown.
func (w *Workspace) ApprovePlan(ctx context.Context, seen Goal) error {
	return w.told(w.agent.Approve(ctx, seen.Plan))
}

// ChangePlan saves the operator's version of the plan.
func (w *Workspace) ChangePlan(ctx context.Context, plan []PlanStep) error {
	return w.told(w.agent.ChangePlan(ctx, plan))
}

// Continue goes on with a goal that stands still.
func (w *Workspace) Continue(ctx context.Context, more bool) error {
	return w.told(w.agent.Resume(ctx, more))
}

// PauseAgent stops what the agent does. Its goal then stands still.
func (w *Workspace) PauseAgent(ctx context.Context) error { return w.told(w.agent.Stop(ctx)) }

// EndGoal gives up the goal.
func (w *Workspace) EndGoal(ctx context.Context) error { return w.told(w.agent.EndGoal(ctx)) }

// AtLimit reports whether a goal stands still because it used all it may.
func AtLimit(g Goal) bool { return strings.HasPrefix(g.Reason, agent.LimitReached) }

// Asked reports whether a goal waits for an answer in its chat.
func Asked(g Goal) bool { return g.State == casefile.JobPaused && g.Reason == agent.Asked }

// Share answers what the agent asked to read.
func (w *Workspace) Share(shown *Sharing, yes, always bool) error {
	return w.told(w.agent.Answer(shown, yes, always))
}

// ShareChat lets the AI that is chosen now read a chat, with or without what was
// said before.
func (w *Workspace) ShareChat(ctx context.Context, target string, earlier bool) error {
	return w.agent.ShareChat(ctx, target, earlier)
}

// ApproveStep lets a step of the agent run once. Typed is the name of a host
// that is outside the scope, and agreed answers the warning.
func (w *Workspace) ApproveStep(ctx context.Context, id int64, typed string, agreed bool) error {
	return w.e.Approve(ctx, id, typed, agreed)
}

// AlwaysAllow lets a step run, and the same one again for 24 hours.
func (w *Workspace) AlwaysAllow(ctx context.Context, id int64) error {
	return w.e.ApproveAlways(ctx, id)
}

// DenyStep says no to a step.
func (w *Workspace) DenyStep(ctx context.Context, id int64) error { return w.e.Decline(ctx, id) }

// InsteadOf makes a checked command take the place of a step of the agent.
func (c Check) InsteadOf(step int64) Check { c.instead = step; return c }

func (w *Workspace) goal(ctx context.Context) (*Goal, error) {
	list, err := w.e.Case().Jobs(ctx)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	j, err := w.e.Case().Job(ctx, list[0].ID)
	return &j, err
}

// Chat is a conversation with the agent.
type Chat struct {
	Target     string
	Turns      []Turn
	Known      int // evidence that was read in it
	Excluded   int // entries of the scope that the AI never hears of
	Used       float64
	Tokens     int64
	Month      float64
	MonthLimit float64
	Priced     bool
	AI         string
}

// Turn is one message.
type Turn struct {
	By      string // "you", "agent" or "summary"
	Text    string
	At      time.Time
	Did     []Did
	Missing []string // evidence it names that does not exist
}

// Did is something the agent did.
type Did struct {
	Tool, What string
	Failed     bool
	Open       bool // it has not ended
	Evidence   []string
	Action     int64
}

// Chat reads a conversation.
func (w *Workspace) Chat(ctx context.Context, target string) (Chat, error) {
	c := w.e.Case()
	out := Chat{Target: target}
	ch, err := c.OpenChat(ctx, target)
	if err != nil {
		return out, err
	}
	turns, err1 := c.Turns(ctx, ch.ID)
	names, err2 := c.Aliases(ctx)
	used, err3 := c.ChatUsage(ctx, ch.ID)
	known, err4 := w.scopeNow(ctx)
	month, _, err5 := w.a.Spent()
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return out, err
	}
	out.Used, out.Tokens, out.Month = used.Dollars, used.Tokens, month
	for _, e := range known.Entries {
		if e.Rule == scope.Exclude {
			out.Excluded++
		}
	}
	if p, err := w.chosenAI(); err == nil {
		out.AI, out.Priced, out.MonthLimit = p.Model, p.Priced, p.MonthLimit
	} else if !errors.Is(err, ErrNoAI) {
		return out, err
	}
	read := map[int64]bool{}
	for _, t := range turns {
		x := Turn{By: map[string]string{casefile.ByOperator: "you", casefile.ByAgent: "agent", casefile.ASummary: "summary"}[t.Role], Text: agent.RealNames(t.Text, names), At: t.At}
		if t.Role == casefile.ByAgent {
			if x.Missing, err = agent.Missing(ctx, c, t.Text); err != nil {
				return out, err
			}
		}
		for _, k := range t.Calls {
			d := Did{Tool: k.Tool, What: agent.RealNames(agent.Describe(k.Tool, k.Input), names), Failed: k.State == casefile.CallFailed, Open: k.State == casefile.CallOpen, Action: k.Action}
			for _, n := range k.Evidence {
				read[n] = true
				d.Evidence = append(d.Evidence, EvidenceID(n))
			}
			x.Did = append(x.Did, d)
		}
		out.Turns = append(out.Turns, x)
	}
	out.Known = len(read)
	return out, nil
}

// SeenByAI is what the AI would be sent in a chat now, word for word.
func (w *Workspace) SeenByAI(ctx context.Context, target string) (string, error) {
	return w.agent.Preview(ctx, target)
}

// EvidenceForAI is what the AI would be sent of evidence.
func (w *Workspace) EvidenceForAI(ctx context.Context, number int64) ([]string, error) {
	text, err := w.agent.SeeEvidence(ctx, EvidenceID(number))
	return strings.Split(strings.TrimRight(text, "\n"), "\n"), err
}

// DeleteChat removes a conversation. What the agent ran and found stays.
func (w *Workspace) DeleteChat(ctx context.Context, target string) error {
	if err := w.agent.Stop(ctx); err != nil {
		return err
	}
	ch, err := w.e.Case().OpenChat(ctx, target)
	if err != nil {
		return err
	}
	return w.e.Case().DeleteChat(ctx, string(action.Operator), ch.ID)
}

// Skill is a plugin with guides for the agent.
type Skill = skills.Listed

func (a *App) skills() (*skills.Store, error) {
	if a.SkillStore != nil {
		return a.SkillStore, nil
	}
	dir, err := home()
	if err != nil {
		return nil, err
	}
	a.files.Lock()
	defer a.files.Unlock()
	if a.store == nil {
		a.store = &skills.Store{Dir: dir + "/skills", Keys: skills.Trusted(), URL: skills.IndexURL, Client: providers.Client()}
	}
	return a.store, nil
}

// Skills lists what is installed and what could be. The error says why there is
// nothing to install.
func (a *App) Skills() ([]Skill, time.Time, error) {
	s, err := a.skills()
	if err != nil {
		return nil, time.Time{}, err
	}
	return s.All()
}

// UpdateSkills gets the newest signed list, and what fits the tools of the open
// workspace.
func (a *App) UpdateSkills(ctx context.Context, w *Workspace) error {
	s, err := a.skills()
	if err != nil {
		return err
	}
	var tools []string
	if w != nil {
		if tools, err = w.e.Tools(ctx); err != nil {
			return err
		}
	}
	kinds, err := a.serverKinds()
	if err != nil {
		return err
	}
	return s.Update(ctx, tools, kinds...)
}

// serverKinds are the presets of the servers that were added.
func (a *App) serverKinds() (kinds []string, err error) {
	list, err := a.Servers()
	for _, s := range list {
		if s.Preset != servers.Other {
			kinds = append(kinds, string(s.Preset))
		}
	}
	return kinds, err
}

// ServerSkills installs the guides about the servers that were added.
func (a *App) ServerSkills(ctx context.Context) error {
	s, err := a.skills()
	if err != nil || len(s.Keys) == 0 {
		return err
	}
	kinds, err := a.serverKinds()
	if err != nil || len(kinds) == 0 {
		return err
	}
	if _, checked, err := s.All(); err != nil {
		return err
	} else if checked.IsZero() {
		return a.UpdateSkills(ctx, nil)
	}
	return s.Fit(ctx, nil, kinds...)
}

const skillsAge = 24 * time.Hour

// FreshSkills does what UpdateSkills does, at most once a day.
func (a *App) FreshSkills(ctx context.Context, w *Workspace) error {
	s, err := a.skills()
	if err != nil || len(s.Keys) == 0 {
		return err
	}
	if _, checked, err := s.All(); err != nil || time.Since(checked) < skillsAge {
		return err
	}
	return a.UpdateSkills(ctx, w)
}

// InstallSkill gets one plugin.
func (a *App) InstallSkill(ctx context.Context, id string) error {
	s, err := a.skills()
	if err != nil {
		return err
	}
	return s.Install(ctx, id)
}

// SwitchSkill turns a plugin on or off.
func (a *App) SwitchSkill(id string, on bool) error {
	s, err := a.skills()
	if err != nil {
		return err
	}
	return s.Switch(id, on)
}

// ReadSkill gives the text of a guide.
func (a *App) ReadSkill(name string) (string, error) {
	s, err := a.skills()
	if err != nil {
		return "", err
	}
	return s.Look(name)
}
