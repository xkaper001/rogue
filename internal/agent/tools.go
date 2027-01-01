package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/engine"
)

// Share is a text the agent wants to read. The operator sees exactly what would
// be sent.
type Share struct {
	What string // such as E-014, or the name of a file
	Text string
}

// toolbox runs the agent's tools during one turn.
type toolbox struct {
	e   *engine.Engine
	f   *Filter
	now func() time.Time
	// share asks the operator whether the agent may read something.
	share func(context.Context, Share) (bool, error)
	// quoted is the evidence that the current call shows to the model, so that
	// deleting it can also clear the copy in the chat.
	quoted []int64
	action int64 // that the current call led to
	draft  int64 // the version of the report that it wrote

	planner
	mode action.Mode
	card func(*Card) // shows a step while it waits or runs, and nil afterwards
}

type tool struct {
	Tool
	run func(b *toolbox, ctx context.Context, in args) (string, error)
}

// args is the input of a call. Models are not strict about types, so neither is
// this.
type args map[string]any

func (a args) str(name string) string {
	switch v := a[name].(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (a args) num(name string) int {
	n, _ := strconv.Atoi(a.str(name))
	return n
}

func (a args) list(name string) []string {
	var out []string
	switch v := a[name].(type) {
	case []any:
		for i := range v {
			if s := (args{"x": v[i]}).str("x"); s != "" {
				out = append(out, s)
			}
		}
	case string:
		out = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
	}
	return out
}

func text(help string) map[string]any  { return map[string]any{"type": "string", "description": help} }
func whole(help string) map[string]any { return map[string]any{"type": "integer", "description": help} }
func texts(help string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": help}
}

// refused is a problem that the model is told about in these words.
type refused struct{ error }

func refuse(format string, a ...any) error { return refused{fmt.Errorf(format, a...)} }

// readTools only read what is saved. They work in every mode.
func readTools(skills bool) []tool {
	list := []tool{
		{Tool{Name: "case_summary", Help: "The scope, targets, open ports, findings and what ran lately. Start here."}, (*toolbox).caseSummary},
		{Tool{Name: "what_changed", Help: "What is new or different in the case.", Fields: map[string]any{"hours": whole("how far to look back, 24 if left out")}}, (*toolbox).whatChanged},
		{Tool{Name: "list_ports", Help: "Every port that was seen, in its newest state.", Fields: map[string]any{"host": text("only this host"), "all": map[string]any{"type": "boolean", "description": "closed and filtered ones too"}}}, (*toolbox).listPorts},
		{Tool{Name: "port_history", Help: "Everything that was ever seen on a host's ports, oldest first.", Fields: map[string]any{"host": text("the host"), "port": whole("only this port")}, Required: []string{"host"}}, (*toolbox).portHistory},
		{Tool{Name: "get_evidence", Help: "Reads saved evidence. The operator may have to allow it. Long evidence is shortened, so ask for lines or a search if you need more.",
			Fields:   map[string]any{"id": text("such as E-014"), "search": text("only lines holding this text"), "from_line": whole("the first line"), "to_line": whole("the last line")},
			Required: []string{"id"}}, (*toolbox).getEvidence},
		{Tool{Name: "list_findings", Help: "The findings so far, with their state and evidence."}, (*toolbox).listFindings},
		{Tool{Name: "graph_paths", Help: "How things in the case are connected: what is near something, or the shortest path between two.",
			Fields: map[string]any{"from": text("a host, a name or a finding"), "to": text("where the path should end")}, Required: []string{"from"}}, (*toolbox).graphPaths},
		{Tool{Name: "vpn_status", Help: "Whether the workspace has a VPN and whether it is up."}, (*toolbox).vpnStatus},
		{Tool{Name: "ls", Help: "Lists a folder of the workspace.", Fields: map[string]any{"path": text("the folder, or nothing for the first one")}}, (*toolbox).ls},
		{Tool{Name: "find", Help: "Finds files in the workspace by a part of their name.", Fields: map[string]any{"name": text("a part of the name, or a pattern such as *.txt")}, Required: []string{"name"}}, (*toolbox).find},
		{Tool{Name: "read", Help: "Reads a text file in the workspace. The operator may have to allow it. Use get_evidence for evidence.",
			Fields: map[string]any{"path": text("the file"), "from_line": whole("the first line"), "to_line": whole("the last line")}, Required: []string{"path"}}, (*toolbox).read},
		{Tool{Name: "grep", Help: "Finds lines holding a text in the files of the workspace. The operator may have to allow it.",
			Fields: map[string]any{"text": text("what to look for, capitals or not"), "path": text("only in this file or folder")}, Required: []string{"text"}}, (*toolbox).grep},
	}
	if skills {
		list = append(list, tool{Tool{Name: skillTool, Help: "Reads one of the guides listed above.", Fields: map[string]any{"name": text("its name")}, Required: []string{"name"}}, (*toolbox).loadSkill})
	}
	return list
}

const skillTool = "load_skill"

func (b *toolbox) loadSkill(_ context.Context, in args) (string, error) {
	if b.skills == nil {
		return "", refuse("There are no guides here.")
	}
	guide, err := b.skills.Read(in.str("name"))
	if err != nil {
		return "", refuse("This guide cannot be read: %v.", err)
	}
	return guide, nil
}

// findingTool writes to the case, but reaches no target.
func findingTool() tool {
	return tool{Tool{Name: "propose_finding", Help: "Writes a finding for the operator to review. Only for a problem that saved evidence shows.",
		Fields: map[string]any{"title": text("one line"), "summary": text("what is wrong, how the evidence shows it and why it matters"), "severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high"}},
			"host": text("where it is"), "port": whole("its port"), "protocol": map[string]any{"type": "string", "enum": []string{"tcp", "udp"}},
			"evidence": texts("the IDs that show it"), "uncertain": text("what is not certain yet"), "fix": text("how to fix it")},
		Required: []string{"title", "summary", "severity", "evidence"}}, (*toolbox).proposeFinding}
}

// call runs one tool. What comes back is always something to tell the model.
func (b *toolbox) call(ctx context.Context, tools []tool, c Call) (r Result, err error) {
	b.quoted, b.action = nil, 0
	r.ID = c.ID
	fail := func(format string, a ...any) (Result, error) {
		r.Failed, r.Text = true, fmt.Sprintf(format, a...)
		return r, nil
	}
	for _, t := range tools {
		if t.Name != c.Tool {
			continue
		}
		var in args
		d := json.NewDecoder(strings.NewReader(b.f.RealJSON(c.Input)))
		d.UseNumber()
		if c.Input != "" {
			if !json.Valid([]byte(c.Input)) || d.Decode(&in) != nil {
				return fail("The input was not valid JSON with named fields. Nothing was done.")
			}
		}
		for _, name := range t.Required {
			if list, ok := in[name].([]any); in.str(name) == "" && (!ok || len(list) == 0) {
				return fail("The field %q is missing. Nothing was done.", name)
			}
		}
		out, err := t.run(b, ctx, in)
		var no refused
		if errors.As(err, &no) {
			return fail("%s", no.Error())
		}
		if err != nil {
			return r, err
		}
		r.Text = out
		return r, nil
	}
	return fail("There is no tool %q here.", c.Tool)
}

var evidenceName = regexp.MustCompile(`(?i)\bE-0*([0-9]{1,15})\b`)

// evidenceNumber reads an ID such as E-014.
func evidenceNumber(id string) (int64, error) {
	m := evidenceName.FindStringSubmatch(id)
	if m == nil || m[0] != id {
		return 0, refuse("%q is not the ID of evidence. They look like E-014.", id)
	}
	return strconv.ParseInt(m[1], 10, 64)
}

// Describe says in a few words what a call was about.
func Describe(tool, input string) string {
	var in args
	d := json.NewDecoder(strings.NewReader(input))
	d.UseNumber()
	_ = d.Decode(&in)
	fields, _ := in["fields"].(map[string]any)
	about := ""
	for _, name := range []string{"command", "what", "id", "path", "name", "text", "host", "from", "title", "number", "target", "url"} {
		if about = in.str(name); about == "" {
			about = args(fields).str(name)
		}
		if about != "" {
			break
		}
	}
	if kind := action.Kind(in.str("kind")); kind.BuiltIn() {
		tool = kind.Title()
	}
	return oneLine(strings.TrimSpace(strings.ReplaceAll(tool, "_", " ") + " " + about))
}
