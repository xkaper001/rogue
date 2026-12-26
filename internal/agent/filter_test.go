package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/redact"
	"github.com/xkaper001/rogue/internal/scope"
)

// world is a made-up workspace, without an engine.
type world struct {
	c       *casefile.Case
	entries []string
	secrets map[string]string
	broken  error
}

func (w *world) Case() *casefile.Case { return w.c }

func (w *world) Known(context.Context) (scope.Context, error) {
	c := scope.Context{Lookups: map[string]scope.Lookup{"db.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}}}
	for _, s := range w.entries {
		e, err := scope.ParseEntry(s)
		if err != nil {
			return c, err
		}
		c.Entries = append(c.Entries, e)
	}
	return c, w.broken
}

func (w *world) Hider(_ context.Context, more map[string]string) (*redact.Hider, error) {
	values := map[string]string{"lab": w.secrets["lab"], "ai": more["ai"]}
	return redact.NewHider(values), nil
}

func newWorld(t *testing.T) *world {
	t.Helper()
	c, err := casefile.Create(t.Context(), t.TempDir(), "Made up")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &world{c: c, secrets: map[string]string{"lab": "s3cr3t-lab"}, entries: []string{"10.0.0.0/24", "!10.0.0.10", "acme.test", "app.acme.test", "!db.acme.test"}}
}

func (w *world) filter(t *testing.T) *Filter {
	t.Helper()
	f, err := NewFilter(t.Context(), w, "the-ai-key")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFilterWords(t *testing.T) {
	w := newWorld(t)
	f := w.filter(t)
	for in, want := range map[string]string{
		"scan all but 10.0.0.10 and db.acme.test": "scan all but [excluded] and [excluded]",
		"it leads to 192.0.2.7":                   "it leads to [excluded]",
		"the login is s3cr3t-lab":                 "the login is {{cred:lab}}",
		"key the-ai-key":                          "key {{cred:ai}}",
		"password: hunter2":                       "password: [hidden]",
		"10.0.0.5 and app.acme.test":              "10.0.0.5 and app.acme.test",
	} {
		if got := f.Words(t.Context(), in); got != want {
			t.Errorf("%q gives %q", in, got)
		}
	}
	if f.Shows("10.0.0.10") || f.Shows("http://db.acme.test/x") || !f.Shows("10.0.0.5") {
		t.Error("what may be shown")
	}
	if got := f.JSON(t.Context(), `{"command":"nmap 10.0.0.10 \"a\"","n":12345678901234567890,"list":["db.acme.test"]}`); got != `{"command":"nmap [excluded] \"a\"","list":["[excluded]"],"n":12345678901234567890}` {
		t.Error(got)
	}
	if got := f.JSON(t.Context(), `{"command": 10.0.0.10`); got != "{}" {
		t.Error(got)
	}
}

const twoHosts = `Nmap scan report for 10.0.0.5
PORT   STATE SERVICE
22/tcp open  ssh

Nmap scan report for 10.0.0.10
PORT    STATE SERVICE
445/tcp open  excluded-service

Nmap scan report for 10.0.0.6
80/tcp open http
10.0.0.10 3389 open
10.0.0.7 21 open
`

func TestFilterOutput(t *testing.T) {
	f := newWorld(t).filter(t)
	got := f.Output(t.Context(), twoHosts, "E-001")
	for _, gone := range []string{"10.0.0.10", "excluded-service", "3389"} {
		if strings.Contains(got, gone) {
			t.Errorf("%s was not removed:\n%s", gone, got)
		}
	}
	for _, kept := range []string{"22/tcp", "80/tcp", "10.0.0.7 21"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%s was removed:\n%s", kept, got)
		}
	}
	long := f.Output(t.Context(), strings.Repeat("line of text\n", 200000)+"password: hunter2\n", "E-002")
	if len(long) > mostText+300 || !strings.Contains(long, "E-002") || strings.Contains(long, "hunter2") {
		t.Errorf("%d bytes", len(long))
	}
}

func TestAliases(t *testing.T) {
	w := newWorld(t)
	if err := w.c.SetSetting(t.Context(), "operator", AliasSetting, "on"); err != nil {
		t.Fatal(err)
	}
	f := w.filter(t)
	in := "app.acme.test and acme.test on 10.0.0.5, not 10.0.0.10. APP.acme.test again, 127.0.0.1 stays"
	want := "DOMAIN-1 and DOMAIN-2 on HOST-1, not [excluded]. DOMAIN-1 again, 127.0.0.1 stays"
	if got := f.Words(t.Context(), in); got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if got := f.RealJSON(`{"command":"curl http://DOMAIN-1:8080/ # HOST-1 HOST-12"}`); got != `{"command":"curl http://app.acme.test:8080/ # 10.0.0.5 HOST-12"}` {
		t.Error(got)
	}
	again := w.filter(t) // after a restart they are the same
	if got := again.Words(t.Context(), "10.0.0.9 10.0.0.5"); got != "HOST-2 HOST-1" {
		t.Error(got)
	}
	w.entries = append(w.entries, "!10.0.0.9") // it was excluded later
	if got := w.filter(t).Words(t.Context(), "HOST-2 and HOST-1"); got != "[excluded] and HOST-1" {
		t.Error(got)
	}
	w.entries = w.entries[:len(w.entries)-1]
	if err := w.c.SetSetting(t.Context(), "operator", AliasSetting, "off"); err != nil {
		t.Fatal(err)
	}
	off := w.filter(t)
	if got := off.Words(t.Context(), "10.0.0.5 HOST-1"); got != "10.0.0.5 10.0.0.5" || off.Real("HOST-2") != "10.0.0.9" {
		t.Error("old messages lost their names:", got)
	}
	if err := w.c.Close(); err != nil {
		t.Fatal(err)
	}
	f.Words(t.Context(), "10.0.0.77")
	if f.Err() == nil {
		t.Error("an alias that was not saved is no problem")
	}
}

type recorder struct{ got []Request }

func (r *recorder) Send(_ context.Context, q Request, _ func(string)) (Reply, error) {
	r.got = append(r.got, q)
	return Reply{Text: "ok"}, nil
}

// Whatever part of a message holds it, nothing gets past the filter.
func TestNothingGoesAroundTheFilter(t *testing.T) {
	w := newWorld(t)
	r := &recorder{}
	m := clean{r, func(ctx context.Context) (*Filter, error) { return NewFilter(ctx, w, "the-ai-key") }}
	bad := "10.0.0.10 s3cr3t-lab the-ai-key password=hunter2"
	q := Request{Messages: []Message{{Role: FromRogue, Text: bad}, {Role: FromOperator, Text: bad},
		{Role: FromAgent, Text: bad, Calls: []Call{{"1", "shell", `{"command":"` + bad + `","10.0.0.10":1}`}}, Results: []Result{{ID: "1", Text: bad}}}}}
	if _, err := m.Send(t.Context(), q, nil); err != nil {
		t.Fatal(err)
	}
	for _, x := range r.got[0].Messages {
		all := x.Text
		for _, c := range x.Calls {
			all += c.Input
		}
		for _, c := range x.Results {
			all += c.Text
		}
		for _, s := range []string{"10.0.0.10", "s3cr3t-lab", "the-ai-key", "hunter2"} {
			if strings.Contains(all, s) {
				t.Errorf("%s: %s went out in %q", x.Role, s, all)
			}
		}
	}
	w.broken = errors.New("no scope")
	if _, err := m.Send(t.Context(), q, nil); err == nil || len(r.got) != 1 {
		t.Error("something was sent without knowing the exclusions")
	}
}
