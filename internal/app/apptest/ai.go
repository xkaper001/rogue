package apptest

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"

	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/app"
)

// AI is a made-up model. It gives the answers a test wrote down, in order.
type AI struct {
	mu      sync.Mutex
	replies []agent.Reply
	sent    []agent.Request
	calls   int

	Models  []app.AIModel
	NoList  bool         // the service has no list of models
	Err     error        // what every request answers
	NoTools bool         // it never uses a tool in the test
	Tests   int          // how many test messages arrived
	Lists   int          // how often it was asked for its models
	Limits  app.AILimits // what stands beside the answer to a test
}

// Says adds an answer in words.
func (a *AI) Says(text string) *AI { return a.add(agent.Reply{Text: text}) }

// Does adds an answer that uses one tool. The input is JSON.
func (a *AI) Does(tool, input string) *AI {
	a.mu.Lock()
	a.calls++
	id := "call-" + strconv.Itoa(a.calls)
	a.mu.Unlock()
	return a.add(agent.Reply{Calls: []agent.Call{{ID: id, Tool: tool, Input: input}}})
}

func (a *AI) add(r agent.Reply) *AI {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.In, r.Out = 1000, 100
	a.replies = append(a.replies, r)
	return a
}

// Sent is everything the model was sent, as one text.
func (a *AI) Sent() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var b strings.Builder
	for _, r := range a.sent {
		for _, m := range r.Messages {
			b.WriteString(string(m.Role) + ": " + m.Text + "\n")
			for _, c := range m.Calls {
				b.WriteString("call " + c.Tool + " " + c.Input + "\n")
			}
			for _, x := range m.Results {
				b.WriteString("result " + x.Text + "\n")
			}
		}
	}
	return b.String()
}

// Requests counts what the model was asked, without the tests.
func (a *AI) Requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sent)
}

// Send implements agent.Model.
func (a *AI) Send(ctx context.Context, r agent.Request, onText func(string)) (agent.Reply, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := errors.Join(ctx.Err(), a.Err); err != nil {
		return agent.Reply{}, err
	}
	if len(r.Tools) == 1 && r.Tools[0].Name == "ready" {
		a.Tests++
		if a.NoTools {
			return agent.Reply{Text: "Hello", In: 20, Out: 2, Limits: a.Limits}, nil
		}
		return agent.Reply{Calls: []agent.Call{{ID: "test", Tool: "ready", Input: "{}"}}, In: 20, Out: 2, Limits: a.Limits}, nil
	}
	a.sent = append(a.sent, r)
	if len(a.replies) == 0 {
		return agent.Reply{}, errors.New("the made-up model has no more answers")
	}
	next := a.replies[0]
	a.replies = a.replies[1:]
	if onText != nil && next.Text != "" {
		onText(next.Text)
	}
	return next, nil
}

func (a *AI) use(w *World) {
	w.App.Connect = func(app.AI) (agent.Model, error) { return a, nil }
	w.App.ModelList = func(context.Context, app.AI) ([]app.AIModel, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.Lists++
		if a.NoList {
			return nil, errors.New("the service does not know this address or model")
		}
		return a.Models, a.Err
	}
}
