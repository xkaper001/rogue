package app

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
)

// The states of a finding, in the order of the columns.
var FindingStates = []string{"Needs review", "Confirmed", "Fixed"}

var stateValues = []casefile.FindingState{casefile.NeedsReview, casefile.Confirmed, casefile.Fixed}

// Severities are the answers to "How serious is it?".
var Severities = []Choice{
	{"high", "High", "Someone could take over or read private data"},
	{"medium", "Medium", "Helps an attacker, but isn't enough alone"},
	{"low", "Low", "Worth fixing when there's time"},
	{"info", "Info", "Good to know, no real risk"},
}

// FindingDraft holds the answers for a new or changed finding.
type FindingDraft struct {
	Number    int64   `json:"number,omitempty"` // set when it changes a saved one
	Step      string  `json:"step"`
	Title     string  `json:"title"`
	Summary   string  `json:"summary"`
	Severity  string  `json:"severity"`
	Uncertain string  `json:"uncertain"`
	Fix       string  `json:"fix"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Evidence  []int64 `json:"evidence"`
}

// Where says what the finding is about.
func (d FindingDraft) Where() string { return where(d.Host, d.Port, d.Protocol) }

func where(host string, port int, protocol string) string {
	if port == 0 {
		return host
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	s := host + ":" + strconv.Itoa(port)
	if protocol != "tcp" {
		s += "/" + protocol
	}
	return s
}

// Finding is a saved finding, ready to draw.
type Finding struct {
	FindingDraft
	ID, By    string
	State     int // the column
	Discarded bool
	Changes   []FindingChange
	Changed   time.Time
}

// FindingChange is one line of its history.
type FindingChange struct {
	What, By string
	At       time.Time
}

func (w *Workspace) findings(ctx context.Context) ([]Finding, error) {
	all, err := w.e.Case().Findings(ctx)
	var out []Finding
	for _, f := range all {
		v := Finding{
			FindingDraft: FindingDraft{Number: f.Number, Title: f.Title, Summary: f.Summary, Severity: f.Severity, Uncertain: f.Uncertain, Fix: f.Fix,
				Host: f.Host, Port: f.Port, Protocol: f.Protocol, Evidence: f.Evidence},
			ID: f.ID(), By: who(f.WrittenBy), Discarded: f.Discarded,
		}
		for i, s := range stateValues {
			if s == f.State {
				v.State = i
			}
		}
		for _, c := range f.Changes {
			v.Changes = append(v.Changes, FindingChange{c.What, who(c.Who), c.At})
			v.Changed = c.At
		}
		out = append(out, v)
	}
	return out, err
}

const operator = string(action.Operator)

// SaveFinding adds a finding, or changes the one the draft is about, and drops
// the draft.
func (w *Workspace) SaveFinding(ctx context.Context, d FindingDraft) (id string, err error) {
	f := d.text()
	if d.Number != 0 {
		err = w.e.Case().EditFinding(ctx, operator, d.Number, f)
	} else {
		d.Number, err = w.e.Case().AddFinding(ctx, operator, f)
	}
	if err != nil {
		return "", err
	}
	return casefile.Finding{Number: d.Number}.ID(), w.e.Case().SaveFindingDraft(ctx, "")
}

// ChangeFinding changes a saved finding, and leaves an unfinished one alone.
func (w *Workspace) ChangeFinding(ctx context.Context, d FindingDraft) error {
	return w.e.Case().EditFinding(ctx, operator, d.Number, d.text())
}

func (d FindingDraft) text() casefile.FindingText {
	return casefile.FindingText{Title: strings.TrimSpace(d.Title), Summary: d.Summary, Severity: d.Severity, Uncertain: d.Uncertain, Fix: d.Fix,
		Host: d.Host, Port: d.Port, Protocol: d.Protocol, Evidence: d.Evidence}
}

// EvidenceID writes the number of a piece of evidence the way people see it.
func EvidenceID(n int64) string { return casefile.Evidence{Number: n}.ID() }

// KeepFindingDraft saves the answers so far. A draft without a title is dropped.
func (w *Workspace) KeepFindingDraft(ctx context.Context, d FindingDraft) error {
	if strings.TrimSpace(d.Title) == "" {
		return w.e.Case().SaveFindingDraft(ctx, "")
	}
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return w.e.Case().SaveFindingDraft(ctx, string(b))
}

// UnfinishedFinding returns the draft, if there is one.
func (w *Workspace) UnfinishedFinding(ctx context.Context) (*FindingDraft, error) {
	text, err := w.e.Case().FindingDraft(ctx)
	if err != nil || text == "" {
		return nil, err
	}
	var d FindingDraft
	return &d, json.Unmarshal([]byte(text), &d)
}

// MoveFinding puts a finding in another column. Evidence is the new check that
// shows a fix.
func (w *Workspace) MoveFinding(ctx context.Context, number int64, column int, evidence int64) error {
	return w.e.Case().MoveFinding(ctx, operator, number, stateValues[column], evidence)
}

// DiscardFinding takes a finding off the board, or puts it back.
func (w *Workspace) DiscardFinding(ctx context.Context, number int64, discard bool) error {
	return w.e.Case().DiscardFinding(ctx, operator, number, discard)
}
