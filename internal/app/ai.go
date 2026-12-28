package app

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/agent"
	"github.com/xkaper001/rogue/internal/providers"
)

// AI is an AI service with one model, without its key.
type AI = providers.Provider

// AIModel is a model that a key can use.
type AIModel = providers.Model

// AIPrice is what a service says that a model costs.
type AIPrice = providers.Price

// Says is what a service says to a question about a model.
type Says = providers.Says

// The answers. Without one, the service says nothing about it.
const (
	Yes = providers.Yes
	No  = providers.No
)

// AIAbilities is what a service says that a model can do.
type AIAbilities = providers.Abilities

// AIService is a service whose address Rogue knows.
type AIService = providers.Service

// KnownAIs are the services to suggest, on this computer or on the internet.
func KnownAIs(local bool) []AIService {
	if local {
		return providers.Here
	}
	return providers.Online
}

// AILimits is how much a key may use, as the service wrote it.
type AILimits = providers.Limits

// Where a price comes from.
const (
	FromService = providers.FromService
	Typed       = providers.Typed
)

// Thinking lists the levels, from the service's own choice to the most.
var Thinking = providers.Thinking

const (
	aiFile      = "ai.json"
	aiDraftFile = "new-ai.json"
	spentFile   = "ai-spending.json"
)

// AISetting is the setting of a workspace that names its AI. Without it, the
// default is used.
const AISetting = "ai"

// AIs lists the services the operator added.
func (a *App) AIs() (list []AI, err error) {
	a.files.Lock()
	defer a.files.Unlock()
	return list, readFile(aiFile, &list)
}

// changeAIs writes the list, then forgets the keys that nothing uses any more.
func (a *App) changeAIs(change func([]AI) []AI) error {
	a.files.Lock()
	defer a.files.Unlock()
	var list []AI
	if err := readFile(aiFile, &list); err != nil {
		return err
	}
	old := slices.Clone(list)
	list = change(list)
	if len(list) > 0 && !slices.ContainsFunc(list, func(p AI) bool { return p.Default }) {
		list[0].Default = true
	}
	err := writeFile(aiFile, list)
	for _, o := range old {
		if err == nil && o.KeyID != "" && !usesKey(list, o.KeyID) {
			err = providers.ForgetKey(o.KeyID)
		}
	}
	return err
}

func usesKey(list []AI, key string) bool {
	return slices.ContainsFunc(list, func(p AI) bool { return p.KeyID == key })
}

// SaveAI adds a service, or replaces the one with the same ID.
func (a *App) SaveAI(p AI) error {
	if err := p.Check(); err != nil {
		return err
	}
	return a.changeAIs(func(list []AI) []AI {
		if i := slices.IndexFunc(list, func(o AI) bool { return o.ID == p.ID }); i >= 0 {
			p.Default = list[i].Default
			list[i] = p
			return list
		}
		p.Default = false
		return append(list, p)
	})
}

// DefaultAI makes a service the one that workspaces use.
func (a *App) DefaultAI(id string) error {
	return a.changeAIs(func(list []AI) []AI {
		for i := range list {
			list[i].Default = list[i].ID == id
		}
		return list
	})
}

// RemoveAI forgets a service and its key.
func (a *App) RemoveAI(id string) error {
	return a.changeAIs(func(list []AI) []AI { return slices.DeleteFunc(list, func(p AI) bool { return p.ID == id }) })
}

// AIDraft is what was answered so far about a service that is being added. The
// key is never part of it.
type AIDraft struct {
	AI
	Local bool   `json:"local,omitempty"`
	Step  string `json:"step,omitempty"`
}

// NewAIDraft starts one.
func NewAIDraft() AIDraft { return AIDraft{AI: AI{ID: rand.Text()}} }

// LoadAIDraft returns the answers from an earlier time, or new ones.
func (a *App) LoadAIDraft() (AIDraft, error) {
	a.files.Lock()
	defer a.files.Unlock()
	d := NewAIDraft()
	err := readFile(aiDraftFile, &d)
	return d, err
}

// SaveAIDraft keeps the answers.
func (a *App) SaveAIDraft(d AIDraft) error {
	a.files.Lock()
	defer a.files.Unlock()
	return writeFile(aiDraftFile, d)
}

// AddAI saves a service that was tested, and forgets the draft.
func (a *App) AddAI(p AI) error { return errors.Join(a.SaveAI(p), a.SaveAIDraft(NewAIDraft())) }

// SetAddress saves where a service is.
func (a *App) SetAddress(p *AI, text string) error {
	text, err := providers.CleanAddress(text)
	if err != nil || text == p.Address {
		return err
	}
	// A key is only for the service it was typed for.
	if err := a.DropKey(p); err != nil {
		return err
	}
	p.Address, p.Model, p.Tested, p.Limits = text, "", time.Time{}, AILimits{}
	return nil
}

// SetKey keeps a key in the keychain. A name such as $AI_KEY means that the key
// is in that environment variable, and nothing means that there is none.
func (a *App) SetKey(p *AI, text string) error {
	text = strings.TrimSpace(text)
	next := AI{KeyFrom: providers.NoKey}
	if name, isVariable := strings.CutPrefix(text, "$"); isVariable {
		if !providers.GoodVariable(name) {
			return errors.New("that is not the name of a variable")
		}
		next.KeyFrom, next.Variable = providers.KeyInEnvironment, name
	} else if text != "" {
		// Under a new name, so that a saved service never gets the key of a
		// change that was not finished.
		next.KeyFrom, next.KeyID = providers.KeyInKeychain, rand.Text()
		if err := providers.SaveKey(next.KeyID, text); err != nil {
			return err
		}
	}
	err := a.DropKey(p)
	p.KeyFrom, p.KeyID, p.Variable = next.KeyFrom, next.KeyID, next.Variable
	return err
}

// DropKey takes the key from an answer. The keychain forgets it, unless a saved
// service uses it.
func (a *App) DropKey(p *AI) error {
	id := p.KeyID
	p.KeyFrom, p.KeyID, p.Variable = "", "", ""
	if id == "" {
		return nil
	}
	list, err := a.AIs()
	if err != nil || usesKey(list, id) {
		return err
	}
	return providers.ForgetKey(id)
}

// KeyPlace says where the key of a service is.
func KeyPlace(p AI) string {
	switch p.KeyFrom {
	case providers.KeyInKeychain:
		return "saved in your system keychain"
	case providers.KeyInEnvironment:
		return "in the variable " + p.Variable
	}
	return "none"
}

// AIModels asks a service for its models.
func (a *App) AIModels(ctx context.Context, p AI) ([]AIModel, error) {
	if a.ModelList != nil {
		return a.ModelList(ctx, p)
	}
	return p.Models(ctx)
}

func (a *App) connect(p AI) (agent.Model, error) {
	if a.Connect != nil {
		return a.Connect(p)
	}
	return agent.Connect(p)
}

// TestAI sends one short test message. It holds nothing about the operator's
// work. What it costs counts towards the limit of the month. The limits are
// those that the service wrote beside its answer, if it did.
func (a *App) TestAI(ctx context.Context, p AI) (AILimits, error) {
	p.Fill()
	if err := p.Check(); err != nil {
		return AILimits{}, err
	}
	m, err := a.connect(p)
	if err != nil {
		return AILimits{}, err
	}
	r, err := agent.Test(ctx, m)
	l, err2 := a.ledger()
	if err2 == nil {
		_, err2 = l.Add(p.Cost(r.In, r.Out), r.In+r.Out)
	}
	return r.Limits, errors.Join(err, err2)
}

func (a *App) ledger() (*providers.Ledger, error) {
	dir, err := home()
	return &providers.Ledger{File: filepath.Join(dir, spentFile), Now: a.Options.Now}, err
}

// Spent is what the AI cost this month, in every workspace.
func (a *App) Spent() (dollars float64, tokens int64, err error) {
	l, err := a.ledger()
	if err != nil {
		return 0, 0, err
	}
	s, err := l.Spent()
	return s.Dollars, s.Tokens, err
}

// Dollars reads an amount of money as someone types it.
func Dollars(s string) (float64, error) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "$"))
	n, err := strconv.ParseFloat(strings.Replace(s, ",", ".", 1), 64)
	if err != nil || !(n >= 0 && n <= 1e6) { // "nan" is neither
		return 0, errors.New("type an amount in dollars, such as 2.50")
	}
	return n, nil
}

// Count reads a number of tokens, such as 128000, 128,000 or 128k.
func Count(s string) (int64, error) {
	s = strings.ToLower(strings.NewReplacer(",", "", " ", "", "_", "").Replace(s))
	times := int64(1)
	switch {
	case strings.HasSuffix(s, "k"):
		times, s = 1000, strings.TrimSuffix(s, "k")
	case strings.HasSuffix(s, "m"):
		times, s = 1_000_000, strings.TrimSuffix(s, "m")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 1e9 {
		return 0, errors.New("type a number, such as 128000")
	}
	return n * times, nil
}

// Commas writes a number with commas in it.
func Commas(n int64) string { return commas(uint64(max(0, n))) }
