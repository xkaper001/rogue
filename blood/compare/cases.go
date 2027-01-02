package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/scope"
)

var ctx = context.Background()

// workspace does the same things to a made-up workspace as cases.blood does.
//
//	case-make DIR N   makes one if it is not there, and adds round N to it
//	case-crash DIR N  the same, but stops without closing it
//	case-old DIR N    makes one as an older version left it, after N migrations
//	case-show DIR     prints everything in it
//	case-check DIR    lets SQLite look for damage
//	case-settings HOW make, make-usual, touch or show the settings in ROGUE_HOME
//	case-steps DIR    prints the hash of every migration
func workspace(what, dir string, args []string) error {
	n := 0
	if len(args) > 0 {
		n, _ = strconv.Atoi(args[0])
	}
	switch what {
	case "case-settings":
		switch dir {
		case "touch":
			return app.TouchSettings()
		case "show": // both apps write some letters and numbers in another way
			return showFiles(os.Getenv("ROGUE_HOME"))
		}
		return app.MakeSettings(dir == "make-usual")
	case "case-steps":
		names, err := filepath.Glob(filepath.Join(dir, "*.sql"))
		for _, name := range names {
			b, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			fmt.Printf("%x\n", sha256.Sum256(b))
		}
		return err
	case "case-old":
		return oldCase(dir, n)
	case "case-check":
		return sqlite(dir, func(db *sql.DB) error {
			for _, q := range []string{"PRAGMA integrity_check", "PRAGMA foreign_key_check", "PRAGMA journal_mode", "PRAGMA user_version", "INSERT INTO search (search) VALUES ('integrity-check')"} {
				var s string
				if err := db.QueryRow(q).Scan(&s); err != nil && !errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("%s: %w", q, err)
				}
				if s != "" {
					fmt.Println(s)
				}
			}
			rows, err := db.Query("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT LIKE 'search\\_%' ESCAPE '\\' ORDER BY name")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					return err
				}
				fmt.Println(strings.Join(strings.Fields(s), " "))
			}
			return rows.Err()
		})
	}
	var c *casefile.Case
	var err error
	if _, missing := os.Stat(filepath.Join(dir, ".rogue")); missing != nil {
		c, err = casefile.Create(ctx, dir, "Acme & <Söhne> \"1\"")
	} else {
		c, err = casefile.Open(ctx, dir)
	}
	if err != nil {
		return err
	}
	if what == "case-show" {
		return errors.Join(show(c), c.Close())
	}
	if err := fill(c, n); err != nil || what == "case-crash" {
		return err
	}
	return c.Close()
}

func sqlite(dir string, f func(*sql.DB) error) error {
	db, err := sql.Open("sqlite", filepath.Join(dir, ".rogue", "case.sqlite"))
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	return errors.Join(f(db), db.Close())
}

func oldCase(dir string, n int) error {
	inside := filepath.Join(dir, ".rogue")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(inside, "workspace.json"), []byte(`{"version":1,"id":"OLD","name":"old"}`), 0o600); err != nil {
		return err
	}
	names, err := filepath.Glob("internal/casefile/migrations/*.sql")
	if err != nil {
		return err
	}
	return sqlite(dir, func(db *sql.DB) error {
		for i, name := range names[:n] {
			b, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			if _, err := db.Exec(string(b) + fmt.Sprintf(";PRAGMA user_version = %d", i+1)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if n < 4 {
			return nil
		}
		_, err := db.Exec("INSERT INTO search (kind, record, text) VALUES ('evidence', 'E-001', 'an old pumpkin')")
		return err
	})
}

var samples = []string{"Apache Tomcat/9.0.30", "Überall ✓ naïve Ärger", "a \"quoted\" <b>word</b> & more", "line one\nline two\ttab", "日本語のテキスト", "O'Brien \\ back"}

// long is a text with many different words.
func long(n int) string {
	var b strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&b, "word%d ", i*(n+3)%4001)
	}
	return b.String()
}

func fill(c *casefile.Case, n int) error {
	word := samples[n%len(samples)]
	var errs []error
	ok := func(err error) { errs = append(errs, err) }
	entry := func(s string) scope.Entry {
		e, err := scope.ParseEntry(s)
		ok(err)
		return e
	}
	r := casefile.Revision{Reference: word, Terms: scope.Terms{Permission: scope.Client, Expires: time.Unix(1_800_000_000+int64(n), 0)},
		Entries: []scope.Entry{entry(fmt.Sprintf("10.0.%d.0/24", n)), entry(fmt.Sprintf("!10.0.%d.10", n)), entry("app.acme.test"), entry("2001:db8::/64")}}
	r.Entries[2].Covers, r.Entries[2].WebPorts = scope.WholeServer, []uint16{443, 8443}
	if n%2 == 1 {
		zone, err := time.LoadLocation("Europe/Paris")
		ok(err)
		r.Terms.Hours = &scope.Hours{Days: scope.Weekdays(1, 2), Start: 9 * time.Hour, End: 17 * time.Hour, Location: zone}
	}
	_, err := c.SaveScope(ctx, "operator", r)
	ok(err)
	host := fmt.Sprintf("10.0.%d.5", n)
	id, err := c.AddAction(ctx, casefile.NewAction{Actor: "operator", Kind: "service_scan", Command: "nmap " + host, ToolsHost: casefile.ThisComputer, Risk: "active",
		State: casefile.StateWaiting, Targets: []casefile.ActionTarget{{Target: host, Verdict: "in scope"}}, TimeLimit: time.Minute, Fields: map[string]string{"target": host, "note": word}})
	ok(err)
	ok(c.Answer(ctx, "operator", id, true, nil))
	ok(c.MoveAction(ctx, "rogue", id, casefile.StateRunning, ""))
	ok(c.SetTool(ctx, id, casefile.Tool{Path: "/usr/bin/nmap", Version: "7.94", Hash: "abc"}))
	e, err := evidence.Save(ctx, c, "rogue", casefile.NewEvidence{Kind: casefile.Output, Action: id, SearchText: word + "\n" + long(n)}, strings.NewReader("raw "+word))
	ok(err)
	ok(c.Record(ctx, e.Number, casefile.Facts{SeenAt: time.Unix(1_700_000_000+int64(n), 0),
		Services: []casefile.ServiceSeen{{Host: host, Port: 80, Protocol: "tcp", State: casefile.PortOpen, Product: word, Version: "1"}, {Host: "10.0.0.5", Port: 22 + n, Protocol: "tcp", State: casefile.PortClosed}},
		Pages:    []casefile.PageSeen{{Site: "http://" + host, URL: "http://" + host + "/x", Status: 200, Size: 12, Title: word, Technologies: []string{"nginx", word}}},
		Leads:    []casefile.LeadSeen{{Title: word, Severity: "low"}}, Addresses: []casefile.AddressSeen{{Name: "app.acme.test", Address: host}}}))
	ok(c.MoveAction(ctx, "rogue", id, casefile.StateDone, ""))
	note, err := evidence.Save(ctx, c, "operator", casefile.NewEvidence{Kind: casefile.Note, SearchText: "zebracorn " + word}, strings.NewReader("zebracorn"))
	ok(err)
	no, err := c.AddAction(ctx, casefile.NewAction{Actor: "agent", Kind: "udp_scan", Command: "nmap -sU " + host, ToolsHost: casefile.ThisComputer, Risk: "active", State: casefile.StateWaiting})
	ok(err)
	ok(c.Answer(ctx, "operator", no, false, []casefile.Decline{{Kind: "udp_scan", Target: host}}))
	ok(c.AlwaysAllow(ctx, "operator", casefile.Allowance{Kind: "service_scan", Target: host, Fields: map[string]string{"z": word, "a": "1"}, Limits: map[string]int{"ports": 1000}}))
	f, err := c.AddFinding(ctx, "agent", casefile.FindingText{Title: word, Summary: "summary " + word, Severity: "medium", Fix: "fix", Uncertain: "?", Host: host, Port: 80, Protocol: "tcp", Evidence: []int64{e.Number, note.Number}})
	ok(err)
	ok(c.MoveFinding(ctx, "operator", f, casefile.Confirmed, 0))
	_, err = c.SaveReport(ctx, "operator", casefile.ReportText{Title: "Report", For: "Acme", Summary: word, Paths: []casefile.ReportPath{{Text: word, Steps: []string{"a", "b"}, Findings: []int64{f}}}})
	ok(err)
	ok(c.SaveReportDraft(ctx, casefile.ReportText{Well: word}))
	ok(c.EditFinding(ctx, "operator", f, casefile.FindingText{Title: "edited " + word, Severity: "high", Evidence: []int64{note.Number}}))
	ok(c.Tick(ctx, "operator", casefile.Tick{Target: host, Item: "passwords", Skipped: n%2 == 0, Reason: word}))
	ch, err := c.OpenChat(ctx, host)
	ok(err)
	job, err := c.AddJob(ctx, "operator", casefile.GoalJob{Chat: ch.ID, Goal: "look at " + word, Mode: "assist", Limits: casefile.Limits{Dollars: 1.25, Tokens: 5000, Steps: 7, Time: 90 * time.Minute}})
	ok(err)
	ok(c.MoveJob(ctx, "operator", job, casefile.JobRunning, ""))
	step, err := c.AddStep(ctx, "agent", job, "scan "+word, "to see")
	ok(err)
	ok(c.UseJob(ctx, job, casefile.Limits{Dollars: 0.1, Tokens: 10, Steps: 1, Time: 1500 * time.Millisecond}))
	ok(c.MoveStep(ctx, "agent", step, casefile.StepDone, word, ""))
	ok(c.MoveJob(ctx, "operator", job, casefile.JobPaused, "wait"))
	turn := casefile.Turn{Role: casefile.ByAgent, Text: word, Job: job, Calls: []casefile.ToolCall{{Name: "c1", Tool: "read", Input: `{"a":1}`}}}
	ok(c.AddTurn(ctx, ch.ID, &turn))
	turn.Calls[0].Result, turn.Calls[0].State, turn.Calls[0].Evidence = "result "+word, casefile.CallDone, []int64{e.Number}
	ok(c.EndCall(ctx, turn.Calls[0]))
	ok(c.ShareChat(ctx, "operator", ch.ID, "x/model", turn.ID))
	ok(c.AnswerShare(ctx, "operator", ch.ID, e.ID(), 30, true, true))
	ok(c.AddUsage(ctx, ch.ID, job, "x", "m", 100, 20, 0.0123))
	ok(c.SetSetting(ctx, "operator", "look", word))
	ok(c.AddCredential(ctx, "operator", casefile.Credential{Name: fmt.Sprint("web", n), Source: casefile.Environment, Reference: "ACME"}))
	_, err = c.Alias(ctx, "HOST", host)
	ok(err)
	ok(c.SetPin(ctx, casefile.Pin{Type: "host", Label: host}, true))
	ok(c.AddTraffic(ctx, []string{host + ":80"}, []casefile.Blocked{{Address: "192.0.2.1", Protocol: "tcp", First: 443, Last: 443}}))
	if n%3 == 2 {
		ok(evidence.Delete(ctx, c, note.Number, "operator", "asked "+word))
	}
	return errors.Join(errs...)
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// show prints every record through the same functions that the screens use.
func show(c *casefile.Case) error {
	var errs []error
	p := func(fields ...any) { fmt.Println(row(fields...)) }
	ok := func(err error) { errs = append(errs, err) }
	p("case", c.ID(), c.Name())
	scopes, err := c.Scopes(ctx)
	ok(err)
	for _, r := range scopes {
		hours := ""
		if h := r.Terms.Hours; h != nil {
			hours = fmt.Sprint(int(h.Days), " ", int(h.Start/time.Second), " ", int(h.End/time.Second), " ", h.Location)
		}
		p("scope", r.Number, ms(r.CreatedAt), r.CreatedBy, r.Reference, r.Terms.Permission, ms(r.Terms.Expires), hours)
		for _, e := range r.Entries {
			p("entry", e.Value, e.Rule, e.Covers == scope.WholeServer, e.WebPorts)
		}
	}
	list, err := c.EvidenceList(ctx)
	ok(err)
	for _, e := range list {
		p("evidence", e.ID(), e.Kind, e.Action, e.File, e.SHA256, e.Size, ms(e.CreatedAt), ms(e.DeletedAt), e.DeletedBy, e.Reason, e.Command, e.Actor, e.Findings)
	}
	actions, err := c.LastActions(ctx, 1000)
	ok(err)
	for _, a := range actions {
		p("action", a.ID, a.Actor, a.Kind, a.Command, pairs(a.Fields), a.State, a.Reason, int64(a.TimeLimit/time.Millisecond), a.ScopeRevision, ms(a.StartedAt), ms(a.EndedAt), a.Tool.Path, a.Tool.Hash)
		for _, t := range a.Targets {
			p("target", t.Target, t.Verdict)
		}
	}
	ports, err := c.Ports(ctx)
	ok(err)
	for _, x := range ports {
		p("port", x.Host, x.Port, x.Protocol, x.State, x.Product, x.Version, ms(x.SeenAt), x.Evidence, ms(x.FirstSeen), x.FirstEvidence)
	}
	scans, err := c.Scans(ctx)
	ok(err)
	for _, s := range scans {
		p("scan", s.Host, ms(s.SeenAt), s.Evidence, s.Kind, len(s.Seen))
	}
	pages, err := c.Pages(ctx)
	ok(err)
	for _, x := range pages {
		p("page", x.Site, x.URL, x.Status, x.Size, x.Title, x.Technologies, x.Evidence)
	}
	leads, err := c.Leads(ctx)
	ok(err)
	for _, x := range leads {
		p("lead", x.Site, x.Title, x.Severity, x.Evidence)
	}
	waiting, err := c.Pending(ctx)
	ok(err)
	for _, x := range waiting {
		p("pending", x.ID, x.Name, x.Address, x.Evidence, ms(x.SeenAt))
	}
	findings, err := c.Findings(ctx)
	ok(err)
	for _, f := range findings {
		p("finding", f.ID(), f.WrittenBy, f.Title, f.Summary, f.Severity, f.State, f.Discarded, f.Uncertain, f.Fix, f.Host, f.Port, f.Protocol, f.Evidence)
		for _, x := range f.Changes {
			p("change", x.What, x.Who, ms(x.At))
		}
	}
	reports, err := c.Reports(ctx)
	ok(err)
	for _, r := range reports {
		changed := []string{}
		for _, n := range slices.Sorted(maps.Keys(r.Findings)) {
			changed = append(changed, fmt.Sprint(n, ":", r.Findings[n]))
		}
		p("report", r.Number, r.Who, ms(r.At), asJSON(r.Text), changed)
	}
	draft, at, there, err := c.ReportDraft(ctx)
	ok(err)
	if there {
		p("draft", ms(at), asJSON(draft))
	}
	jobs, err := c.Jobs(ctx)
	ok(err)
	for _, j := range jobs {
		j, err = c.Job(ctx, j.ID)
		ok(err)
		p("job", j.ID, j.Chat, j.Goal, j.Mode, j.State, j.Reason, asJSON(j.Limits), asJSON(j.Used), j.ApprovedBy, ms(j.ApprovedAt))
		for _, s := range j.Plan {
			p("step", s.ID, s.What, s.Why, s.State, s.Result, s.Reason, s.Evidence)
		}
	}
	chats, err := c.Chats(ctx)
	ok(err)
	for _, ch := range chats {
		u, err := c.ChatUsage(ctx, ch.ID)
		ok(err)
		p("chat", ch.ID, ch.Target, ch.AI, ch.From, fmt.Sprintf("%.6f", u.Dollars), u.Tokens)
		turns, err := c.Turns(ctx, ch.ID)
		ok(err)
		for _, t := range turns {
			p("turn", t.ID, t.Role, t.Text, ms(t.At), t.Job)
			for _, x := range t.Calls {
				p("call", x.ID, x.Name, x.Tool, x.Input, x.Result, x.State, x.Evidence)
			}
		}
	}
	for i := range 8 {
		ticks, err := c.Ticks(ctx, fmt.Sprintf("10.0.%d.5", i))
		ok(err)
		for _, t := range ticks {
			p("tick", t.Target, t.Item, t.Skipped, t.Reason, t.Who, ms(t.At))
		}
	}
	history, err := c.History(ctx, 10000)
	ok(err)
	for _, e := range history {
		p("history", e.ID, ms(e.At), e.Actor, e.Event)
	}
	notes, err := c.NoteTexts(ctx)
	ok(err)
	for _, k := range slices.Sorted(maps.Keys(notes)) {
		p("note", k, notes[k])
	}
	allowed, err := c.Allowances(ctx, time.Now())
	ok(err)
	for _, a := range allowed {
		p("allowed", a.Kind, a.Target, pairs(a.Fields), a.Limits["ports"])
	}
	declines, err := c.Declines(ctx)
	ok(err)
	p("declines", len(declines))
	work, err := c.Finished(ctx)
	ok(err)
	p("finished", len(work))
	traffic, err := c.BlockedTraffic(ctx, 100)
	ok(err)
	for _, b := range traffic {
		p("blocked", b)
	}
	creds, err := c.Credentials(ctx)
	ok(err)
	for _, x := range creds {
		p("credential", x.Name, x.Source, x.Reference)
	}
	look, err := c.Setting(ctx, "look")
	ok(err)
	p("setting", look)
	aliases, err := c.Aliases(ctx)
	ok(err)
	p("aliases", pairs(aliases))
	pins, err := c.Pins(ctx)
	ok(err)
	p("pins", len(pins))
	for _, w := range []string{"zebra", "apache", "tomcat", "uberall", "Überall", "ärger", "naive", "word", "quoted", "line two", "日本語のテキスト", "brien", "word12", "word12 zebracorn", "edited", "10.0", "nothing", "nginx", "pumpkin"} {
		hits, err := c.Search(ctx, w)
		ok(err)
		out := []string{}
		for _, h := range hits {
			out = append(out, h.Kind+" "+h.Record)
		}
		p("search", w, out)
	}
	head, err := c.VerifyLog(ctx)
	ok(err)
	p("log", head)
	return errors.Join(errs...)
}

// showFiles prints the JSON files in a folder with their fields in order.
func showFiles(dir string) error {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, name := range names {
		var v any
		b, err := os.ReadFile(name)
		if err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(v, "", " ")
		fmt.Printf("%s\n%s\n", filepath.Base(name), out)
	}
	return err
}

func asJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		fail(err.Error())
	}
	return string(b)
}

func pairs(m map[string]string) string {
	out := []string{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k+"="+m[k])
	}
	return strings.Join(out, ";")
}
