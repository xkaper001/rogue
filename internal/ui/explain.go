package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

// explanation says in plain words what is selected.
type explanation struct {
	title, kind         string
	text, matters, next string
	keys                bool // it shows every key instead
	top                 int
}

func (m *Model) explain() tea.Cmd {
	e := &explanation{title: "Rogue", kind: "home", text: "A workspace holds one job: what you may test, what you found, and the proof.", next: "Press n to make one. Nothing is contacted until you run something."}
	if x, ok := m.screen.(interface{ explain(*Model) explanation }); ok {
		v := x.explain(m)
		e = &v
	}
	m.push(e)
	return nil
}

func (e *explanation) typing() bool { return false }
func (e *explanation) width() int   { return 72 }

func (e *explanation) key(m *Model, k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc", "enter":
		m.pop()
	case "?":
		e.keys, e.top = !e.keys, 0
	default:
		if e.keys {
			e.top = max(0, scrollBy(k, e.top))
		}
	}
	return nil
}

var allKeys = []hint{
	{"↑ ↓ j k", "move"}, {"tab", "next pane or view"}, {"enter", "open"}, {"esc", "close or go back"}, {"r", "run an action on the selection"},
	{"a", "ask about the selection"}, {"g", "give the agent a goal"}, {"c", "chat with the agent"}, {"l", "lessons"}, {"m", "change mode"},
	{"f", "new finding from the selection"}, {"x", "stop the selected job, after asking"}, {"i", "import a scan"}, {"p t b", "in Auto: pause, take over, edit the brief"}, {"/", "filter the list, or find in text"},
	{"< >", "make this pane narrower or wider"}, {"=", "all panes as wide as usual"},
	{"^K", "search everything, or run any command"}, {"?", "explain the selection, then these keys"}, {"^C", "quit"},
}

func (e *explanation) draw(m *Model, w int) []string {
	l := m.look
	if e.keys {
		room := max(3, min(len(allKeys), m.h-10))
		e.top = max(0, min(e.top, len(allKeys)-room))
		out := []string{l.label("Keys"), ""}
		for _, k := range allKeys[e.top : e.top+room] {
			out = append(out, paint(w, nil, span{k.key + spaces(12-cellWidth(k.key)), l.key}, span{k.does, l.plain}))
		}
		return append(out, l.rule(w), l.hints(w, []hint{{"?", "back"}, {"↑↓", "scroll"}}, []hint{{"esc", "close"}}))
	}
	out := append([]string{ends(w, nil, []span{{e.title, l.bold}}, []span{{e.kind, l.dim}}), ""}, wrap(e.text, w, l.plain)...)
	for _, part := range [][2]string{{"Why it matters", e.matters}, {"Next step", e.next}} {
		if part[1] != "" {
			out = append(append(out, "", l.label(part[0])), wrap(part[1], w, l.plain)...)
		}
	}
	return append(out, l.rule(w), l.hints(w, []hint{{"?", "all keys"}}, []hint{{"esc", "close"}}))
}

func (f *form) explain(*Model) explanation {
	p := f.page()
	next := "Every answer is saved, so you can leave and finish later. Nothing is contacted while you answer."
	if f.unsaved {
		next = "Nothing is contacted while you answer, and nothing changes before the end."
	}
	return explanation{title: p.title, kind: "question", text: p.help, next: next}
}

var agentHelp = map[string]string{
	app.Plan:  "The AI plans one step at a time, from what the last one brought. It asks before each step that would reach a target, and your yes covers only the command you see.",
	app.Learn: "The AI asks what you would do and why, and answers your reasoning. It never starts anything that reaches a target. You do that.",
	app.Auto:  "The AI answers questions from what Rogue lets it read. To let it work alone, write a brief with b.",
}

func (w *work) explain(m *Model) explanation {
	t, p, _ := w.about()
	switch {
	case w.coaches() && w.toRight:
		return (*lessons)(nil).explain(m)
	case w.alone() && (w.toRight || w.left == navWork):
		return explanation{title: "Working alone", kind: w.snap.Mode + " mode", text: "The agent plans a step, runs it, reads the result and plans the next one. It does what the brief allows without asking. Everything else is skipped and listed, so that you can decide.",
			matters: "It works only while Rogue is open and the firewall is on. If either stops, so does the agent", next: "Read what it found, and confirm only what the evidence shows."}
	case w.toRight:
		return explanation{title: "The agent", kind: w.snap.Mode + " mode", text: agentHelp[w.snap.Mode],
			matters: "It may have read text that somebody wrote to mislead it, so look at the command and not only at its reason", next: "Press d to say no. It may not try the same thing again."}
	case p.Number != 0:
		return explainPort(p)
	case t.Name != "":
		return explainTarget(t, m.offLimits(t.Name))
	}
	if w.left == navVPN {
		return (*vpnScreen)(nil).explain(m)
	}
	if w.left == navServers {
		return (&settings{page: serversPage}).explain(m)
	}
	return map[string]explanation{
		navFindings: explainFindings, navEvidence: explainEvidence, navTimeline: explainTimeline, navGraph: explainGraph, navChecklist: explainChecklist, navReport: explainReport, navScope: explainScope, navJobs: explainJobs,
	}[w.left]
}

func explainPort(p app.Port) explanation {
	means, matters := p.Meaning()
	e := explanation{title: p.Name(), kind: "port", text: "A port is a numbered door into a computer.", matters: matters, next: "Run a service scan to find out what answers here."}
	if means != "" {
		e.text += " " + itoa(p.Number) + ": " + strings.ToLower(means[:1]) + means[1:] + "."
	}
	if p.Product != "" {
		e.text += " Here, " + p.Product + " is answering."
		e.next = "Check whether this version has known problems, then press f if it is worth a finding."
	}
	if p.Web() != "" {
		e.next = "Run a web fingerprint, then look for pages that aren’t linked."
	}
	if !p.IsOpen() {
		e.text += " It did not answer as open the last time anyone looked."
		e.next = "Scan again if you expected it to be open."
	}
	return e
}

func explainTarget(t app.Target, offLimits string) explanation {
	e := explanation{title: t.Name, kind: t.Kind}
	switch t.State {
	case app.Excluded:
		e.text = "This is off limits. " + offLimits
		e.matters = "Touching something the client left out can break the law and your contract"
		e.next = "If this is a mistake, change it in Scope."
		return e
	case app.NeedsReview:
		e.text = "This turned up in a result, but your scope does not cover it. Nothing contacts it until you decide."
		e.matters = "It may belong to someone else"
		e.next = "Ask the client. If they agree, add it in Scope."
		return e
	}
	switch t.Kind {
	case app.RangeTarget:
		e.text, e.next = "A range is a block of neighbouring addresses. You may test all of them, except what is excluded.", "Press r to find which addresses answer."
	case app.NameTarget:
		e.text, e.next = "A name leads to one or more addresses. Rogue looks them up before every run and asks if they changed.", "Press r to look it up or check a page."
	default:
		e.text, e.next = "A host is one computer on the network. Each open port on it is a program that answers.", "Press r and run a service scan."
	}
	return e
}

var (
	explainFindings = explanation{title: "Findings", kind: "case", text: "A finding is a problem you can prove. It starts at Needs review and is confirmed once the evidence supports it.",
		matters: "The report holds only what somebody confirmed", next: "Read the evidence, then confirm the finding or discard it."}
	explainEvidence = explanation{title: "Evidence", kind: "case", text: "Everything a tool printed is saved as it was. Reader is the easy view, Laid out gives each part of XML or JSON its own line, and Original is the untouched text.",
		matters: "A finding without proof is only a guess", next: "Mark a line and press f to write a finding from it."}
	explainTimeline = explanation{title: "Timeline", kind: "case", text: "Everything that happened here, by day: scans, findings, notes, and every change to the scope or the mode. Changes lists only the scans that saw something else than the one before.",
		matters: "A client may ask what you did and when. A port that a newer scan does not name was not seen this time, which doesn’t mean it’s closed", next: "Press n to write down what no tool can know, such as what the client told you."}
	explainChecklist = explanation{title: "Checklist", kind: "case", text: "What a careful tester checks on a target, for the network and for a web app. Rogue ticks what your case proves. You tick or skip the rest and say why.",
		matters: "It shows what nobody has looked at yet, and later what was left out on purpose", next: "Open it and look at the first line without a tick."}
	explainReport = explanation{title: "Report", kind: "case", text: "What the client gets. You write the words, and Rogue adds the scope, the dates, the findings that you confirmed, and the list of evidence. Saving makes a new version and never changes an older one.",
		matters: "It is the only thing most people will ever read of your test", next: "Write the summary last, and in words that someone without technical knowledge understands."}
	explainGraph = explanation{title: "Graph", kind: "case", text: "How the names, machines, services and findings of this workspace are connected. Rogue makes it from the case each time. Things that say little are drawn as one, and what is excluded is marked.",
		matters: "A problem on one machine may be reachable from a name you didn’t think of", next: "Press tab to see the way from one thing to another."}
	explainPath = explanation{title: "Path", kind: "graph", text: "The shortest way from one thing to another, with at most eight steps, and the evidence for each. An excluded asset is never on it.",
		matters: "It shows a client why a small problem matters: how somebody would get there", next: "Press e to check the evidence of each step."}
	explainScope = explanation{title: "Scope", kind: "case", text: "The scope is what you may test. An exclusion beats everything else, and every change is kept as a new version.",
		matters: "Testing outside your permission can be illegal", next: "Press n to add a target, or start it with ! to exclude one."}
	explainJobs = explanation{title: "Jobs", kind: "case", text: "A job is one command that Rogue runs for you. Up to three run at once and the others wait.",
		next: "Press x to stop one. What it found is kept."}
)

func (*findings) explain(*Model) explanation    { return explainFindings }
func (*evidence) explain(*Model) explanation    { return explainEvidence }
func (*timeline) explain(*Model) explanation    { return explainTimeline }
func (*scopeEditor) explain(*Model) explanation { return explainScope }
func (*jobs) explain(*Model) explanation        { return explainJobs }
