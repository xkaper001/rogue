package agent

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/providers"
)

// script is a made-up model that follows a list of answers.
type script struct {
	mu      sync.Mutex
	answers []func(Request) (Reply, error)
	got     []Request
	calls   int
}

func (s *script) add(f func(Request) (Reply, error)) *script {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers = append(s.answers, f)
	return s
}

func (s *script) says(text string) *script {
	return s.add(func(Request) (Reply, error) { return Reply{Text: text, In: 1000, Out: 100}, nil })
}

func (s *script) fails(err error) *script {
	return s.add(func(Request) (Reply, error) { return Reply{}, err })
}

// does adds an answer with one or more tool calls, as name and input in turn.
func (s *script) does(what ...string) *script {
	r := Reply{In: 1000, Out: 100}
	for i := 0; i < len(what); i += 2 {
		s.calls++
		r.Calls = append(r.Calls, Call{ID: fmt.Sprint("c", s.calls), Tool: what[i], Input: what[i+1]})
	}
	return s.add(func(Request) (Reply, error) { return r, nil })
}

func (s *script) Send(ctx context.Context, q Request, onText func(string)) (Reply, error) {
	s.mu.Lock()
	s.got = append(s.got, q)
	if len(s.answers) == 0 {
		s.mu.Unlock()
		return Reply{}, errors.New("the made-up model has no more answers")
	}
	next := s.answers[0]
	s.answers = s.answers[1:]
	s.mu.Unlock()
	r, err := next(q)
	if ctx.Err() != nil {
		return Reply{}, ctx.Err()
	}
	if onText != nil && r.Text != "" {
		onText(r.Text)
	}
	return r, err
}

func (s *script) sent() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.got...)
}

func all(q Request) string {
	var b strings.Builder
	for _, m := range q.Messages {
		b.WriteString(string(m.Role) + ": " + m.Text + "\n")
		for _, c := range m.Calls {
			b.WriteString("call " + c.Tool + c.Input + "\n")
		}
		for _, x := range m.Results {
			b.WriteString("result " + x.Text + "\n")
		}
	}
	return b.String()
}

type office struct {
	*lab
	*Agent
	model    *script
	ai       providers.Provider
	mode     action.Mode
	settings Settings
	waits    []time.Duration
	sleeps   func(time.Duration)
	changed  chan struct{}
}

func newOffice(t *testing.T) *office {
	t.Helper()
	o := &office{lab: newLab(t), model: &script{}, mode: action.PlanMode, changed: make(chan struct{}, 1)}
	o.lab.prints = func(string) string { return scanXML }
	o.ai = priced()
	o.hire(t)
	return o
}

func priced() providers.Provider {
	p := providers.Provider{Address: "https://ai.example/v1", Model: "m1", KeyFrom: providers.NoKey, Priced: true, In: 1, Out: 10}
	p.Fill()
	return p
}

func (o *office) hire(t *testing.T) {
	t.Helper()
	a, err := New(t.Context(), Options{Engine: o.lab.Engine, Mode: func() action.Mode { return o.mode }, Settings: func() Settings { return o.settings },
		AI: func() (AI, error) { return AI{Provider: o.ai, Model: o.model, Key: "the-ai-key"}, nil }, Ledger: &providers.Ledger{File: filepath.Join(o.Case().Dir(), "..", "spent.json")},
		Now: o.lab.clock,
		Sleep: func(ctx context.Context, d time.Duration) error {
			o.waits = append(o.waits, d)
			if o.sleeps != nil {
				o.sleeps(d)
			}
			return ctx.Err()
		},
		Changed: func() {
			select {
			case o.changed <- struct{}{}:
			default:
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	o.Agent = a
	t.Cleanup(func() { _ = a.Close() })
}

func (o *office) idle(t *testing.T) View {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := o.Agent.Wait(ctx); err != nil {
		t.Fatalf("still working: %+v", o.View())
	}
	return o.View()
}

// until waits for something to show up on the screen.
func (o *office) until(t *testing.T, ok func(View) bool) View {
	t.Helper()
	late := time.After(20 * time.Second)
	for {
		if v := o.View(); ok(v) {
			return v
		}
		select {
		case <-o.changed:
		case <-late:
			t.Fatalf("it never came: %+v", o.View())
		}
	}
}

func card(v View) bool    { return v.Card != nil }
func sharing(v View) bool { return v.Sharing != nil }

func (o *office) goal(t *testing.T) casefile.GoalJob {
	t.Helper()
	list, err := o.Case().Jobs(t.Context())
	if err != nil || len(list) == 0 {
		t.Fatal(err, len(list))
	}
	j, err := o.Case().Job(t.Context(), list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func ok(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

// look is the first step the made-up model plans.
const look = `{"what":"Scan the host","why":"to see what runs"}`

const scanFive = `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"see what runs"}`

// yes lets the step that waits run once.
func (o *office) yes(t *testing.T) string {
	t.Helper()
	c := o.until(t, func(v View) bool { return v.Card != nil && o.Undecided(v.Card.ID) }).Card
	ok(t, o.lab.Approve(t.Context(), c.ID, "", false))
	return c.Command
}

func TestAGoalFromStartToEnd(t *testing.T) {
	o := newOffice(t)
	o.model.does("run_action", scanFive). // before next_step: refused
						does("next_step", look, "run_action", scanFive).
						does("finish_goal", `{"summary":"done"}`, "next_step", `{"what":"Another","why":"x"}`). // too early, both
						does("finish_step", `{"state":"done","result":"SSH is open E-099"}`, "finish_step", `{"state":"done"}`).
						does("finish_step", `{"state":"done","result":"SSH is open E-001"}`, "next_step", `{"what":"Look at the version","why":"OpenSSH was seen"}`, "finish_step", `{"state":"done","result":"nothing else"}`).
						does("finish_goal", `{"summary":"One open port E-001. Nothing is left."}`)
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	v := o.until(t, card)
	if v.Card.Why != "see what runs" || !v.Busy || len(o.ran()) != 0 {
		t.Errorf("%+v", v)
	}
	if j := o.goal(t); len(j.Plan) != 1 || j.Plan[0].What != "Scan the host" || j.Plan[0].State != casefile.StepRunning {
		t.Errorf("%+v", j.Plan)
	}
	ok(t, o.lab.Approve(t.Context(), v.Card.ID, "", false))
	if v := o.idle(t); v.Problem != "" {
		t.Fatal(v.Problem)
	}
	j := o.goal(t)
	if j.State != casefile.JobDone || j.Reason != "One open port E-001. Nothing is left." || j.Plan[0].Result != "SSH is open E-001" || len(j.Plan[0].Evidence) != 1 || len(j.Plan) != 2 || j.Used.Steps != 6 {
		t.Errorf("%+v", j)
	}
	last := all(o.model.sent()[5])
	for _, want := range []string{"Plan it with next_step first", `"Scan the host" is not over yet`, `"Scan the host" is still open`, "There is no E-099", "Say in \"result\"", "22/tcp open OpenSSH", "[done] Scan the host"} {
		if !strings.Contains(last, want) {
			t.Errorf("%q is not in:\n%s", want, last)
		}
	}
	if u, err := o.Case().ChatUsage(t.Context(), 1); err != nil || u.Tokens != 6*1100 {
		t.Errorf("%+v %v", u, err)
	}
}

// The second step is planned from the result of the first, and nothing reaches a
// target before its own yes.
func TestPlanGoesOneStepAtATime(t *testing.T) {
	o := newOffice(t)
	o.model.does("next_step", look).does("run_action", scanFive).
		add(func(q Request) (Reply, error) {
			if j := o.goal(t); len(j.Plan) != 1 || len(o.ran()) != 1 || !strings.Contains(all(q), "22/tcp open OpenSSH") {
				t.Errorf("the next step is planned too early: %+v, ran %q", j.Plan, o.ran())
			}
			return Reply{In: 1, Out: 1, Calls: []Call{{ID: "x1", Tool: "finish_step", Input: `{"state":"done","result":"SSH E-001"}`}, {ID: "x2", Tool: "next_step", Input: `{"what":"Look at the web page","why":"a server may run there"}`}}}, nil
		}).
		does("shell", shell("curl http://10.0.0.5/")).
		does("finish_step", `{"state":"done","result":"a page E-002"}`).does("finish_goal", `{"summary":"Done."}`)
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	if o.until(t, card); len(o.ran()) != 0 || len(o.goal(t).Plan) != 1 {
		t.Fatalf("ran %q", o.ran())
	}
	o.yes(t)
	c := o.until(t, func(v View) bool { return v.Card != nil && strings.Contains(v.Card.Command, "curl") }).Card
	if len(o.ran()) != 1 {
		t.Errorf("the second step ran without its own yes: %q", o.ran())
	}
	if j := o.goal(t); len(j.Plan) != 2 || j.Plan[0].State != casefile.StepDone || j.Plan[1].State != casefile.StepRunning {
		t.Errorf("%+v", j.Plan)
	}
	ok(t, o.lab.Approve(t.Context(), c.ID, "", false))
	ok(t, o.Answer(o.until(t, sharing).Sharing, true, true))
	if v := o.idle(t); v.Problem != "" || len(o.ran()) != 2 || o.goal(t).State != casefile.JobDone {
		t.Errorf("%+v, ran %q", v, o.ran())
	}
}

func TestANoLeadsToAnotherStep(t *testing.T) {
	o := newOffice(t)
	o.model.does("next_step", look, "run_action", scanFive, "run_action", scanFive, "shell", shell("nmap 10.0.0.6")).
		does("finish_step", `{"state":"skipped","reason":"the operator said no"}`, "next_step", `{"what":"The same again","why":"x"}`, "run_action", scanFive).
		does("finish_step", `{"state":"skipped","reason":"refused"}`, "next_step", `{"what":"Another host","why":"x"}`, "shell", shell("nmap 10.0.0.6")).
		does("finish_step", `{"state":"skipped","reason":"the operator said no"}`, "finish_goal", `{"summary":"Nothing was allowed."}`)
	ok(t, o.SetGoal(t.Context(), "", "look"))
	asked := o.deny(t)
	if len(asked) != 2 || !strings.Contains(asked[0], "10.0.0.5") || !strings.Contains(asked[1], "10.0.0.6") || len(o.ran()) != 0 {
		t.Errorf("asked %q, ran %q", asked, o.ran())
	}
	if j := o.goal(t); j.State != casefile.JobDone || len(j.Plan) != 3 {
		t.Errorf("%+v", j)
	}
}

func TestGoalsBelongToTheirMode(t *testing.T) {
	o := newOffice(t)
	o.model.says("Which port?").says("Which port?")
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	o.idle(t)
	for _, mode := range []action.Mode{action.Learn, action.ByHand, "direct"} {
		o.mode = mode
		if err := o.Resume(t.Context(), false); !errors.Is(err, ErrMode) {
			t.Error(mode, err)
		}
		if err := o.SetGoal(t.Context(), "", "x"); !errors.Is(err, ErrMode) {
			t.Error(mode, err)
		}
	}
	o.mode = action.PlanMode
	if err := o.SetGoal(t.Context(), "", "x"); !errors.Is(err, ErrOtherGoal) {
		t.Error(err)
	}
	ok(t, o.EndGoal(t.Context()))
	if len(o.model.sent()) != 2 || o.goal(t).State != casefile.JobStopped {
		t.Error("something ran")
	}
}

func TestQuestionsAndAnswers(t *testing.T) {
	o := newOffice(t)
	o.model.says("Which port do you mean?").says("Which port do you mean?")
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	o.idle(t)
	if j := o.goal(t); j.State != casefile.JobPaused || j.Reason != Asked {
		t.Fatalf("%+v", j)
	}
	o.model.does("finish_goal", `{"summary":"Stopped as you said."}`)
	ok(t, o.Say(t.Context(), "", "None. Stop here."))
	o.idle(t)
	if j := o.goal(t); j.State != casefile.JobDone || j.Reason != "Stopped as you said." {
		t.Errorf("%+v", j)
	}
}

// After Rogue closed in the middle of a step, nothing runs until the operator
// says so, and the same step is asked about again.
func TestAfterACrash(t *testing.T) {
	o := newOffice(t)
	o.hold = make(chan struct{})
	scan := `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"x"}`
	o.model.does("next_step", look, "run_action", scan, "list_ports", `{}`)
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	ok(t, o.ApproveAlways(t.Context(), o.until(t, card).Card.ID))
	for len(o.ran()) == 0 {
		time.Sleep(time.Millisecond)
	}
	dir := o.Case().Dir()
	ok(t, o.Agent.Close(), o.lab.Engine.Close())
	o.hold = nil
	o.open(dir)
	o.hire(t)
	j := o.goal(t)
	if j.State != casefile.JobInterrupted || j.Plan[0].State != casefile.StepInterrupted || o.View().Busy || len(o.ran()) != 1 {
		t.Fatalf("%+v ran %v", j, o.ran())
	}
	o.model.does("run_action", scan). // the yes of that step is used up
						does("finish_step", `{"state":"failed","reason":"it was cut off"}`, "next_step", look, "run_action", scan).says("ok").says("ok")
	ok(t, o.Resume(t.Context(), false))
	v := o.until(t, card) // even though it is always allowed
	sent := o.model.sent()
	if got := all(sent[len(sent)-1]); strings.Count(got, cutOff) != 2 {
		t.Errorf("the model does not know what was cut off:\n%s", got)
	}
	ok(t, o.Decline(t.Context(), v.Card.ID))
	o.idle(t)
	if len(o.ran()) != 1 {
		t.Error("it ran again")
	}
}

func TestSharingEvidence(t *testing.T) {
	o := newOffice(t)
	o.evidence("the page says hello\n", nil)
	read := `{"id":"E-001"}`
	o.model.does("get_evidence", read).says("I cannot read it.")
	ok(t, o.Say(t.Context(), "", "what does it say?"))
	v := o.until(t, sharing)
	if !strings.Contains(v.Sharing.Text, "the page says hello") || strings.Contains(all(o.model.sent()[0]), "hello") {
		t.Errorf("%+v", v.Sharing)
	}
	ok(t, o.Answer(v.Sharing, false, false))
	o.idle(t)
	if o.Answer(v.Sharing, true, true) == nil {
		t.Error("an old question was answered")
	}
	if got := all(o.model.sent()[1]); strings.Contains(got, "hello\n") || !strings.Contains(got, "does not want to share E-001") {
		t.Error(got)
	}
	o.model.does("get_evidence", read).does("get_evidence", `{"id":"E-001","search":"hello"}`).says("It says hello E-001.")
	ok(t, o.Say(t.Context(), "", "you may read it now"))
	ok(t, o.Answer(o.until(t, sharing).Sharing, true, true))
	o.idle(t) // the second time there was no question
	if got := all(o.model.sent()[4]); !strings.Contains(got, "1: the page says hello") {
		t.Error(got)
	}
	// Deleting evidence also takes it out of what the model reads.
	ok(t, o.Case().DeleteEvidence(t.Context(), 1, "operator", "client asked"))
	o.model.says("ok")
	ok(t, o.Say(t.Context(), "", "thanks"))
	o.idle(t)
	if got := all(o.model.sent()[5]); strings.Contains(got, "the page says hello") {
		t.Error(got)
	}
}

func TestLimits(t *testing.T) {
	o := newOffice(t)
	o.ai.JobLimit = 0.01 // a request costs $0.002, and less than 200 tokens are left after some
	for i := range 20 {
		o.model.does("list_ports", fmt.Sprintf(`{"host":"10.0.0.%d"}`, i))
	}
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	v := o.idle(t)
	j := o.goal(t)
	if j.State != casefile.JobPaused || !strings.HasPrefix(j.Reason, LimitReached) || j.Used.Dollars > 0.01 || v.Problem != j.Reason {
		t.Errorf("%+v %+v", j, v)
	}
	before := len(o.model.sent())
	ok(t, o.Resume(t.Context(), false))
	o.idle(t)
	if len(o.model.sent()) != before {
		t.Error("it went on without room")
	}
	ok(t, o.Resume(t.Context(), true))
	o.idle(t)
	if len(o.model.sent()) == before {
		t.Error("it did not go on")
	}
	for _, q := range o.model.sent() {
		if q.Most <= 0 || float64(q.Most)*o.ai.Out/1e6 > 0.01 {
			t.Errorf("one answer could cost more than the limit: %d tokens", q.Most)
		}
	}

	o.ai.MonthLimit = 0.001
	if ok(t, o.Say(t.Context(), "10.0.0.5", "hi")); !strings.Contains(o.idle(t).Problem, "month") {
		t.Error(o.View().Problem)
	}
}

// A price that the service gave counts like one that was typed.
func TestLimitsWithAPriceFromTheService(t *testing.T) {
	o := newOffice(t)
	p := providers.Provider{Address: "https://ai.example/v1", KeyFrom: providers.NoKey}
	p.Take(providers.Model{Name: "m1", Window: 100_000, Price: providers.Price{Known: true, In: 1, Out: 10, UpTo: true}}, o.lab.clock())
	p.Fill()
	p.JobLimit = 0.01
	ok(t, p.Check())
	o.ai = p
	for i := range 20 {
		o.model.does("list_ports", fmt.Sprintf(`{"host":"10.0.0.%d"}`, i))
	}
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	o.idle(t)
	if j := o.goal(t); j.State != casefile.JobPaused || !strings.HasPrefix(j.Reason, LimitReached) || j.Used.Dollars == 0 || j.Used.Dollars > 0.01 || j.Limits.Tokens != 0 {
		t.Errorf("%+v", j)
	}
	o.ai.MonthLimit = 0.001
	if ok(t, o.Say(t.Context(), "10.0.0.5", "hi")); !strings.Contains(o.idle(t).Problem, "month") {
		t.Error(o.View().Problem)
	}
}

// The longest answer of the model makes a request smaller, never larger.
func TestTheLongestAnswerBoundsARequest(t *testing.T) {
	most := func(window, longest int) int64 {
		o := newOffice(t)
		o.ai.Window, o.ai.Most, o.ai.JobLimit = window, longest, 1000
		o.ai.MonthLimit = 1000
		o.model.says("hello")
		ok(t, o.Say(t.Context(), "", "hi"))
		o.idle(t)
		return o.model.sent()[0].Most
	}
	for _, c := range []struct {
		window, longest int
		want            int64
	}{{128_000, 0, mostAnswer}, {128_000, 4096, 4096}, {128_000, 1_000_000, mostAnswer}, {32_000, 0, 8000}, {32_000, 16_000, 8000}} {
		if got := most(c.window, c.longest); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestGoingInCircles(t *testing.T) {
	o := newOffice(t)
	for range 5 {
		o.model.does("list_ports", `{ "host": "10.0.0.5" }`)
	}
	ok(t, o.Say(t.Context(), "", "go"))
	if v := o.idle(t); !strings.Contains(v.Problem, "three times") || len(o.model.sent()) != 3 {
		t.Errorf("%+v after %d", v, len(o.model.sent()))
	}
	o = newOffice(t)
	for i := range 9 {
		o.model.does("shell", fmt.Sprintf(`{"command":"nmap 192.0.2.%d","why":"x"}`, i))
	}
	o.setScope("10.0.0.0/24", "!192.0.2.0/24")
	ok(t, o.Say(t.Context(), "", "go"))
	if v := o.idle(t); !strings.Contains(v.Problem, "six things") || len(o.ran()) != 0 {
		t.Errorf("%+v", v)
	}
}

func TestBusyServiceIsTriedAgain(t *testing.T) {
	o := newOffice(t)
	busy := errors.Join(ErrBusy, errors.New("the service has too much to do"))
	o.model.fails(busy).fails(busy).says("hello")
	ok(t, o.Say(t.Context(), "", "hi"))
	if v := o.idle(t); v.Problem != "" || len(o.waits) != 2 || o.waits[1] <= o.waits[0] {
		t.Errorf("%+v %v", v, o.waits)
	}
	o.model.fails(errors.New("the key was refused"))
	ok(t, o.Say(t.Context(), "", "hi"))
	if v := o.idle(t); v.Problem != "the key was refused" {
		t.Errorf("%+v", v)
	}
	for range 9 {
		o.model.fails(busy)
	}
	ok(t, o.Say(t.Context(), "", "hi"))
	if v := o.idle(t); v.Problem != "the service has too much to do" || len(o.model.sent()) != 8 {
		t.Errorf("%+v after %d", v, len(o.model.sent()))
	}
}

func TestLongChatsAreSummarised(t *testing.T) {
	o := newOffice(t)
	o.ai.Window = 12_000
	o.evidence("x", &casefile.Facts{Services: []casefile.ServiceSeen{seen("10.0.0.5", 22, "OpenSSH")}})
	for i := range 3 {
		long := "answer " + fmt.Sprint(i) + strings.Repeat(" word", 2000)
		o.model.add(func(Request) (Reply, error) { return Reply{Text: long}, nil }) // this service does not count
		ok(t, o.Say(t.Context(), "", "question "+fmt.Sprint(i)))
		o.idle(t)
	}
	o.model.says("The operator asked three questions.").says("fine")
	ok(t, o.Say(t.Context(), "", "the last question"))
	if v := o.idle(t); v.Problem != "" {
		t.Fatal(v.Problem)
	}
	sent := o.model.sent()
	got := all(sent[len(sent)-1])
	for _, want := range []string{"The operator asked three questions.", "22/tcp open OpenSSH", "the last question"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(got, "answer 0") || len(sent[len(sent)-2].Tools) != 0 {
		t.Error("the old turns are still sent")
	}
	turns, err := o.Case().Turns(t.Context(), 1)
	if err != nil || len(turns) != 9 || !strings.HasPrefix(turns[1].Text, "answer 0") {
		t.Errorf("the full chat was not kept: %d %v", len(turns), err)
	}
}

func TestAnotherAI(t *testing.T) {
	o := newOffice(t)
	o.model.says("hello")
	ok(t, o.Say(t.Context(), "", "OLD WORDS"))
	o.idle(t)
	o.ai.Model = "m2"
	if err := o.Say(t.Context(), "", "hi"); !errors.Is(err, ErrOtherAI) {
		t.Fatal(err)
	}
	ok(t, o.ShareChat(t.Context(), "", false))
	o.model.says("hello")
	ok(t, o.Say(t.Context(), "", "NEW WORDS"))
	o.idle(t)
	if got := all(o.model.sent()[1]); strings.Contains(got, "OLD WORDS") || !strings.Contains(got, "NEW WORDS") {
		t.Error(got)
	}
	o.ai.Model = "m3"
	ok(t, o.ShareChat(t.Context(), "", true))
	o.model.says("hello")
	ok(t, o.Say(t.Context(), "", "hi"))
	o.idle(t)
	if got := all(o.model.sent()[2]); strings.Contains(got, "OLD WORDS") || !strings.Contains(got, "NEW WORDS") {
		t.Error("what one AI was not shown reached the next:", got)
	}
}

func TestStoppingAndSteering(t *testing.T) {
	o := newOffice(t)
	go_ := make(chan struct{})
	asked := make(chan struct{})
	o.model.add(func(Request) (Reply, error) { close(asked); <-go_; return Reply{Text: "first", In: 1, Out: 1}, nil }).says("second")
	ok(t, o.Say(t.Context(), "", "one"))
	<-asked
	ok(t, o.Say(t.Context(), "", "and also two"))
	if err := o.Say(t.Context(), "10.0.0.5", "x"); !errors.Is(err, ErrWorking) {
		t.Error(err)
	}
	close(go_)
	o.idle(t)
	if s := o.model.sent(); len(s) != 2 || !strings.Contains(all(s[1]), "and also two") {
		t.Errorf("%d requests", len(s))
	}

	o.model.does("next_step", look, "shell", `{"command":"nmap 10.0.0.5","why":"x"}`)
	ok(t, o.SetGoal(t.Context(), "", "look at 10.0.0.5"))
	id := o.until(t, card).Card.ID
	ok(t, o.Stop(t.Context()))
	if a, err := o.Case().Action(t.Context(), id); err != nil || a.State != casefile.StateCancelled {
		t.Errorf("%+v %v", a, err)
	}
	if j := o.goal(t); j.State != casefile.JobPaused || j.Plan[0].State != casefile.StepNeedsYou || o.View().Problem != "" {
		t.Errorf("%+v %+v", j, o.View())
	}
}

func TestLearnModeTurnsStepsIntoSuggestions(t *testing.T) {
	o := newOffice(t)
	o.mode = action.Learn
	o.model.does("run_action", `{"kind":"service_scan","fields":{"target":"10.0.0.5"},"why":"x"}`).says("You could scan it.")
	ok(t, o.Say(t.Context(), "10.0.0.5", "what now?"))
	if v := o.idle(t); v.Problem != "" || len(o.ran()) != 0 || !strings.Contains(all(o.model.sent()[1]), "now a suggestion") {
		t.Errorf("%+v", v)
	}
}
