package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/action"
	"github.com/xkaper001/rogue/internal/casefile"
)

type box struct {
	*toolbox
	cards chan Card
	t     *testing.T
	asked []Share
	no    bool
}

func (l *lab) box() *box {
	l.t.Helper()
	f, err := NewFilter(l.t.Context(), l.Engine, "", false)
	if err != nil {
		l.t.Fatal(err)
	}
	b := &box{t: l.t, cards: make(chan Card, 10)}
	b.toolbox = &toolbox{mode: action.PlanMode, card: func(c *Card) {
		if c != nil {
			b.cards <- *c
		}
	}, e: l.Engine, f: f, now: l.timeNow, share: func(_ context.Context, s Share) (bool, error) {
		b.asked = append(b.asked, s)
		return !b.no, nil
	}}
	return b
}

func (b *box) use(tool, input string) Result {
	b.t.Helper()
	r, err := b.call(b.t.Context(), append(append(readTools(false), findingTool()), actTools()...), Call{ID: "1", Tool: tool, Input: input})
	if err != nil {
		b.t.Fatalf("%s: %v", tool, err)
	}
	return r
}

func (b *box) gives(tool, input string, want ...string) string {
	b.t.Helper()
	r := b.use(tool, input)
	for _, w := range want {
		if r.Failed || !strings.Contains(r.Text, w) {
			b.t.Errorf("%s %s: %q is not in:\n%s", tool, input, w, r.Text)
		}
	}
	return r.Text
}

func (b *box) refuses(tool, input string) {
	b.t.Helper()
	ended := make(chan struct{})
	defer close(ended)
	go func() { // a step that waits here would wait for ever
		select {
		case c := <-b.cards:
			b.t.Errorf("%s became a question: %s", input, c.Command)
			_ = b.e.Cancel(context.Background(), c.ID)
		case <-ended:
		}
	}()
	if r := b.use(tool, input); !r.Failed {
		b.t.Errorf("%s %s gave:\n%s", tool, input, r.Text)
	}
}

// Nothing excluded may come out of any tool, whichever table it is in.
func TestCaseTools(t *testing.T) {
	l := newLab(t, "10.0.0.0/24", "app.acme.test")
	l.evidence("first", &casefile.Facts{Services: []casefile.ServiceSeen{seen("10.0.0.5", 22, "OpenSSH"), seen("10.0.0.10", 445, "SECRETSMB")},
		Assets: []casefile.Seen{{Kind: casefile.HostAsset, Value: "10.0.0.10"}},
		Pages:  []casefile.PageSeen{{Site: "http://app.acme.test", URL: "http://app.acme.test/login", Status: 200, Title: "Sign in\n- fake row"}, {Site: "http://10.0.0.10", URL: "http://10.0.0.10/x", Status: 200, Title: "SECRETSMB"}},
		Leads:  []casefile.LeadSeen{{Site: "http://10.0.0.10", Title: "SECRETSMB", Severity: "high"}, {Site: "http://app.acme.test", Title: "old jquery", Severity: "low"}}})
	l.setScope("10.0.0.0/24", "!10.0.0.10", "app.acme.test") // excluded afterwards
	b := l.box()

	b.gives("propose_finding", `{"title":"SSH allows passwords","summary":"s","severity":"low","host":"10.0.0.5","port":"22","evidence":["E-001"]}`, "F-001")
	if _, err := l.Case().AddFinding(t.Context(), "operator", casefile.FindingText{Title: "SECRETSMB", Summary: "x", Severity: "high", Host: "10.0.0.10", Evidence: []int64{1}}); err != nil {
		t.Fatal(err)
	}
	all := b.gives("case_summary", "", "10.0.0.0/24", "some things are excluded", "10.0.0.5 22/tcp open OpenSSH", "/login", "old jquery", "F-001") +
		b.gives("list_ports", `{}`, "OpenSSH") + b.gives("what_changed", `{"hours":1}`, "was not seen, now open OpenSSH") + b.gives("list_findings", ``, "F-001 low, needs review, 10.0.0.5 22/tcp") +
		b.gives("port_history", `{"host":"10.0.0.5"}`, "22/tcp open OpenSSH") + b.gives("graph_paths", `{"from":"F-001"}`, "was found on", "offers") +
		b.gives("graph_paths", `{"from":"f-001","to":"10.0.0.5"}`, "was found on") + b.gives("vpn_status", ``, "no VPN")
	if strings.Contains(all, "SECRETSMB") || strings.Contains(all, "10.0.0.10") {
		t.Errorf("something excluded came out:\n%s", all)
	}
	if strings.Contains(all, "\n- fake row") {
		t.Error("a page title made a row of its own")
	}
	b.refuses("port_history", `{"host":"10.0.0.10"}`)
	b.gives("list_ports", `{"host":"10.0.0.10"}`, "No such ports")
	b.gives("graph_paths", `{"from":"10.0.0.10"}`, "Nothing in the case")
	if len(b.asked) != 0 {
		t.Error("facts of the case need no question")
	}
	for _, bad := range []string{`{"title":"x","summary":"y","severity":"low","evidence":["E-099"]}`, `{"title":"x","summary":"y","severity":"low"}`, `{"title":"x","summary":"y","severity":"huge","evidence":["E-001"]}`,
		`{"title":"x","summary":"y","severity":"low","evidence":["the scan"]}`, `not json`, `[1]`} {
		b.refuses("propose_finding", bad)
	}
	b.refuses("format_disk", `{}`)
	if got := l.ran(); len(got) != 0 {
		t.Errorf("reading started %q", got)
	}
}

func TestReadingEvidence(t *testing.T) {
	l := newLab(t)
	mixed := l.evidence(twoHosts+"\n\npassword: hunter2\n", nil)
	b := l.box()
	got := b.gives("get_evidence", `{"id":"`+mixed+`"}`, "22/tcp", "[hidden]")
	if len(b.asked) != 1 || b.asked[0].What != mixed || b.asked[0].Text != got {
		t.Errorf("the operator saw something else: %+v", b.asked)
	}
	// Asking for only a few lines must not take away what says whose they are.
	for _, in := range []string{`{"id":"E-001","search":"445"}`, `{"id":"E-001","from_line":6,"to_line":8}`, `{"id":"E-001","search":"excluded-service"}`} {
		if got := b.use("get_evidence", in).Text; strings.Contains(got, "445") || strings.Contains(got, "excluded-service") {
			t.Errorf("%s gave %s", in, got)
		}
	}
	xml := `<?xml version="1.0"?><nmaprun scanner="nmap" start="1"><host><status state="up"/><address addr="10.0.0.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="excluded-service"/></port></ports></host>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host><runstats><finished time="2"/></runstats></nmaprun>`
	l.evidence(xml, nil)
	got = b.gives("get_evidence", `{"id":"E-002"}`, "10.0.0.5 22/tcp open", "also holds something excluded")
	if strings.Contains(got, "445") || strings.Contains(got, "excluded-service") {
		t.Error(got)
	}
	b.no = true
	b.refuses("get_evidence", `{"id":"E-001"}`)
	b.refuses("get_evidence", `{"id":"E-009"}`)
	b.refuses("get_evidence", `{"id":"../../etc/passwd"}`)
}

func TestFileTools(t *testing.T) {
	l := newLab(t)
	dir := l.Case().Dir()
	outside := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(outside, "secret.txt"), "OUTSIDE")
	write(filepath.Join(dir, "notes", "todo.txt"), "look at 10.0.0.5\ntoken=abc123def\nleave 10.0.0.10 alone\n")
	write(filepath.Join(dir, "binary"), "a\x00b")
	l.evidence("OUTSIDE of the file tools", nil)
	for name, to := range map[string]string{"link": filepath.Join(outside, "secret.txt"), "dirlink": outside, "own": ".rogue", "notes/up": "../.rogue"} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	b := l.box()
	b.gives("ls", ``, "notes/", "evidence/")
	b.gives("ls", `{"path":"/notes/"}`, "todo.txt")
	b.gives("find", `{"name":"*.TXT"}`, "notes/todo.txt")
	if got := b.gives("read", `{"path":"notes/todo.txt"}`, "look at 10.0.0.5", "token=[hidden]"); strings.Contains(got, "10.0.0.10") {
		t.Error(got)
	}
	b.gives("grep", `{"text":"LOOK"}`, "notes/todo.txt: look at 10.0.0.5")
	if len(b.asked) != 2 {
		t.Errorf("asked %d times", len(b.asked))
	}
	for _, p := range []string{"../secret.txt", filepath.Join(outside, "secret.txt"), "/etc/passwd", "link", "dirlink/secret.txt", "notes/../../x", ".rogue/case.sqlite", ".ROGUE/case.sqlite", "own/case.sqlite", "notes/up/case.sqlite",
		"notes/../.rogue/case.sqlite", "binary", "notes", "nothing", "evidence/x", "Evidence", "notes/todo.txt/x", "~/x", "notes\\..\\..\\x", "\x00"} {
		r, err := b.call(t.Context(), readTools(false), Call{Tool: "read", Input: `{"path":` + quote(p) + `}`})
		if err != nil || !r.Failed {
			t.Errorf("read %q: %v %q", p, err, r.Text)
		}
	}
	all := b.use("ls", ``).Text + b.use("find", `{"name":"*"}`).Text + b.use("grep", `{"text":"OUTSIDE"}`).Text + b.use("ls", `{"path":".rogue"}`).Text + b.use("ls", `{"path":"dirlink"}`).Text
	for _, s := range []string{".rogue", "secret.txt", "case.sqlite", "of the file tools"} {
		if strings.Contains(all, s) {
			t.Errorf("%s can be seen:\n%s", s, all)
		}
	}
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, "\x00", `\u0000`).Replace(s) + `"`
}
