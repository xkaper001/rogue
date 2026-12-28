package app_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	"github.com/xkaper001/rogue/internal/casefile"
	"github.com/xkaper001/rogue/internal/evidence"
	"github.com/xkaper001/rogue/internal/export"
	"github.com/xkaper001/rogue/internal/export/exporttest"
)

const known = "Zebra/crossing 77"

// planted are secrets that are made up, in every form that package redact
// knows, with the part that must not come out. They are joined from parts, so
// that tools which look for leaked keys do not stop at this file.
var planted = func() map[string]string {
	b32, h32 := strings.Repeat("0a1B", 8), strings.Repeat("0a1b", 8)
	pass := "pass" + "word"
	out := map[string]string{
		"at " + known + " it opened": known, "form=Zebra%2Fcrossing+77&go": "crossing+77", "Zebra%2Fcrossing%2077": "crossing%2077",
		pass + ": hunter-a": "hunter-a", "DB_" + strings.ToUpper(pass) + "=hunter-b": "hunter-b", `{"` + pass + `":"hunter-c"}`: "hunter-c",
		"<" + pass + ">hunter-d</" + pass + ">": "hunter-d", `<input name="csrf_token" value="hunter-e">`: "hunter-e",
		"tool --" + pass + " hunter-f": "hunter-f", "mysql -u root -phunter-g": "hunter-g", "curl -u admin:" + "hunter-h http://10.0.0.5/": "hunter-h",
		"ftp://bob:" + "hunter-i@10.0.0.5/": "hunter-i", "[+] corp\\admin:" + "hunter-j": "hunter-j",
		"Authorization: Basic aHVudGVyOmhp": "aHVudGVyOmhp", "Set-Cookie: sid=hunter-k; Path=/": "hunter-k", "bearer hunter-L123456": "hunter-L123456",
		"-----BEGIN OPENSSH " + "PRIVATE KEY-----\n\nhunterkeyline\n\nmorehunter\n-----END OPENSSH " + "PRIVATE KEY-----": "morehunter",
		"AGE-SECRET-KEY-1" + "HUNTERM": "HUNTERM", "id AKIA" + "HUNTERNHUNTERNHH": "HUNTERNHUNTERNHH", "ghp_" + b32: b32, "sk-" + b32: b32,
		"eyJ" + "hbGciOi.eyJzdWIi.hunterq": "hunterq", "root:$6$salt$hunterr/.:19000": "hunterr", "admin:500:" + h32 + ":::": h32,
		"mail hunter.s@acme.test": "hunter.s", "\x1b[1m" + pass + "\x1b[0m=hunter-t": "hunter-t", "Zebra\x1b[31m/crossing 77": "crossing 77",
		"PuTTY-User-Key-File-3: ssh-rsa\nhunterputty\nPrivate-MAC: " + h32: "hunterputty", `{\"` + pass + `\":\"hunter-u\"}`: "hunter-u",
		`"X-Api-Key": "hunter-v"`: "hunter-v", `curl -H 'Cookie: a=hunter-w'`: "hunter-w", `value="hunter-x" name="` + pass + `"`: "hunter-x",
		"pin='hunter-y'": "hunter-y", "$db_pass => 'hunter-z';": "hunter-z", "smbclient -U bob%" + "hunter-0 //10.0.0.5/c": "hunter-0",
		"bob::CORP:1122334455667788:" + h32 + ":0101": "1122334455667788", "{SSHA}" + "hunter1hunter1": "hunter1hunter1", "hunter.2%40acme.test": "hunter.2",
		"hooks.slack.com/services/" + "T0/B0/hunter3": "hunter3", "discord.com/api/webhooks/" + "1/hunter4": "hunter4",
	}
	for _, start := range []string{"AIza", "ya29.", "GOCSPX-", "github_pat_", "glpat-", "xoxb-", "xapp-", "sk_live_", "whsec_", "npm_", "pypi-", "hf_", "hvs.", "12345678:AA"} {
		secret := "Hu" + strings.Repeat("nT5", 11) // 35 letters
		out["key "+start+secret+" end"] = start + secret
	}
	out["key SG."+b32+"."+b32+" end"] = "SG." + b32
	for _, start := range []string{"dop_v1_", "shpat_"} {
		out["key "+start+h32+" end"] = start + h32
	}
	return out
}()

// secretive is a workspace with a secret of every form in every place that a
// person or a tool can fill.
func secretive(t *testing.T) *app.Workspace {
	t.Helper()
	ws := connected(t)
	all := strings.Join(slices.Sorted(maps.Keys(planted)), "\n")
	for _, s := range slices.Sorted(maps.Keys(planted)) { // the same evidence number each time
		save(t, ws, casefile.Import, s)
	}
	save(t, ws, casefile.Import, all)
	must(t, ws.AddCredentialForTest("door", known))
	_, err := ws.SaveFinding(ctx, app.FindingDraft{Title: "Login with " + known, Summary: all, Uncertain: all, Fix: all, Severity: "high", Host: "10.0.0.5", Evidence: []int64{2, 3}})
	must(t, err)
	must(t, ws.MoveFinding(ctx, 2, 1, 0))
	all, _ = app.PlainText(all) // a report never holds hidden characters
	_, err = ws.SaveReport(ctx, app.ReportText{Title: "About " + known, For: "Acme " + known, Summary: all, Method: all, Findings: all, Well: all,
		Paths: []casefile.ReportPath{{Text: all, Steps: []string{all}}}})
	must(t, err)
	return ws
}

func save(t *testing.T, ws *app.Workspace, kind casefile.EvidenceKind, text string) casefile.Evidence {
	t.Helper()
	e, err := evidence.Save(ctx, ws.Case(), "operator", casefile.NewEvidence{Kind: kind}, strings.NewReader(text))
	must(t, err)
	return e
}

// opened is everything that can be read in an export, by file.
func opened(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	out := map[string]string{filepath.Base(path): filepath.Base(path) + "\n" + string(b)}
	add := func(name string, b []byte) {
		if strings.HasSuffix(name, ".pdf") {
			b = append(b, exporttest.PDFText(t, b)...)
		}
		if strings.HasSuffix(name, ".md") {
			b = append(b, regexp.MustCompile(`\\([[:punct:]])`).ReplaceAll(b, []byte("$1"))...)
		}
		out[name] = name + "\n" + string(b)
	}
	if !strings.HasSuffix(path, ".zip") {
		add(filepath.Base(path), b)
		return out
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	must(t, err)
	for _, f := range z.File {
		r, err := f.Open()
		must(t, err)
		x, err := io.ReadAll(r)
		must(t, err)
		add(f.Name, x)
	}
	return out
}

func exported(t *testing.T, ws *app.Workspace, o app.ExportOptions) (*app.Exported, map[string]string) {
	t.Helper()
	x, err := ws.Export(ctx, o)
	if err != nil {
		t.Fatalf("%s: %v", o.What, err)
	}
	return x, opened(t, x.Path)
}

func TestNoSecretIsInAnyExport(t *testing.T) {
	ws := secretive(t)
	for _, f := range app.ExportFormats {
		for _, aliases := range []bool{false, true} {
			_, files := exported(t, ws, app.ExportOptions{What: f.ID, Aliases: aliases})
			for name, text := range files {
				for from, secret := range planted {
					if strings.Contains(text, secret) {
						t.Errorf("%s, %s holds %q, from %q", f.ID, name, secret, from)
					}
				}
				if strings.Contains(text, "crossing") {
					t.Errorf("%s, %s holds a part of the credential", f.ID, name)
				}
			}
		}
	}
	// The test looks in the right places: without hiding they are all there.
	x, files := exported(t, ws, app.ExportOptions{What: app.EverythingZip, Secrets: true})
	all := strings.Join(slices.Collect(maps.Values(files)), "\n")
	for from, secret := range planted {
		if !strings.Contains(all, secret) {
			t.Errorf("%q was not planted, from %q", secret, from)
		}
	}
	if !strings.Contains(strings.Join(x.Notes, "\n"), "NOT hidden") || strings.Contains(filepath.Base(x.Path), "zebra") {
		t.Errorf("%+v", x)
	}
	for _, name := range []string{"report.pdf", "report.html", "report.md", "findings.csv", "findings.json", "findings.md"} {
		if !strings.Contains(files[name], "hunter") && !strings.Contains(files[name], "0a1") && !strings.Contains(files[name], "crossing") {
			t.Errorf("the test cannot see a secret in %s", name)
		}
	}
	// Each secret also has a piece of evidence of its own, after the first two.
	for i, from := range slices.Sorted(maps.Keys(planted)) {
		if name := "evidence/" + app.EvidenceID(int64(i+3)) + ".txt"; !strings.Contains(files[name], planted[from]) {
			t.Errorf("the test cannot see %q in %s, from %q", planted[from], name, from)
		}
	}
	var told []string
	for _, e := range timelineOf(t, ws).Events {
		if e.Kind == "export" {
			told = append(told, e.Text)
		}
	}
	if len(told) != 2*len(app.ExportFormats)+1 || !strings.Contains(told[0], "WITH passwords and keys") || strings.Contains(told[1], "WITH") {
		t.Errorf("%q", told)
	}
}

// What the operator types for sudo or ssh passes through Rogue and stays nowhere.
func TestAPasswordForSudoIsInNoFile(t *testing.T) {
	w, ws := reopened(t)
	h := w.Host()
	h.Login.Password, h.Login.Prompt = typed(), "password: "
	set, err := w.App.SetUpHost("kali", "")
	must(t, err)
	must(t, set.ReadKey(ctx))
	for _, f := range []func(context.Context) error{set.SignIn, ws.Prepare} {
		if _, err := asked(t, f, "not "+typed(), typed()); err != nil {
			t.Fatal(err)
		}
	}
	must(t, errors.Join(set.Save(), set.Close(), ws.AllowWithoutGateway(ctx)))
	w.Answer("nmap", apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH"))
	start(t, ws, "service_scan", "target", "10.0.0.5")
	_, err = ws.SaveReport(ctx, app.ReportText{Summary: "Hello"})
	must(t, err)
	_, err = ws.SaveFinding(ctx, app.FindingDraft{Title: "Old", Summary: "Old", Severity: "low", Host: "10.0.0.5", Evidence: []int64{1}})
	must(t, err)
	must(t, ws.MoveFinding(ctx, 1, 1, 0))
	for _, f := range app.ExportFormats {
		_, files := exported(t, ws, app.ExportOptions{What: f.ID, Secrets: true})
		for name, text := range files {
			if strings.Contains(text, typed()) {
				t.Errorf("%s, %s holds the password", f.ID, name)
			}
		}
	}
	if n := holding(t, typed(), "Hello"); n < 2 {
		t.Errorf("only %d files hold what was saved, so this looks in the wrong places", n)
	}
}

// holding fails if a file of the workspaces or of Rogue's home folder holds the
// secret. It returns how many hold the other text.
func holding(t *testing.T, secret, other string) (n int) {
	t.Helper()
	for _, dir := range []string{os.Getenv("ROGUE_HOME"), os.Getenv("ROGUE_WORKSPACES")} {
		must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(p)
			if bytes.Contains(b, []byte(secret)) || strings.Contains(p, secret) {
				t.Errorf("%s holds the password", p)
			}
			if bytes.Contains(b, []byte(other)) {
				n++
			}
			return err
		}))
	}
	return n
}

func timelineOf(t *testing.T, ws *app.Workspace) *app.Timeline {
	t.Helper()
	l, err := ws.Timeline(ctx)
	must(t, err)
	return l
}

func TestAliasesInExports(t *testing.T) {
	ws := connected(t)
	must(t, ws.MoveFinding(ctx, 1, 1, 0))
	save(t, ws, casefile.Note, "On APP.acme.test we saw 10.0.0.5, and mail.app.acme.test at 192.0.2.7.\n")
	_, err := ws.SaveReport(ctx, app.ReportText{Title: "Test of app.acme.test", Summary: "We used 10.0.0.5 (app.acme.test)."})
	must(t, err)
	for _, f := range app.ExportFormats {
		x, files := exported(t, ws, app.ExportOptions{What: f.ID, Aliases: true})
		for name, text := range files {
			for _, bad := range []string{"10.0.0.5", "acme.test", "ACME.TEST", "192.0.2.7"} {
				if strings.Contains(text, bad) {
					t.Errorf("%s, %s holds %s", f.ID, name, bad)
				}
			}
		}
		if !strings.Contains(strings.Join(x.Notes, " "), "not a guarantee") {
			t.Errorf("%s: %q", f.ID, x.Notes)
		}
	}
	_, files := exported(t, ws, app.ExportOptions{What: app.EverythingZip, Aliases: true})
	if !strings.Contains(files["evidence/E-003.txt"], "we saw HOST-") || !strings.Contains(files["report.md"], "Test of DOMAIN-") {
		t.Errorf("%s\n%s", files["evidence/E-003.txt"], files["report.md"])
	}
}

func TestWhatAnExportHolds(t *testing.T) {
	ws := connected(t)
	if _, err := ws.Export(ctx, app.ExportOptions{What: app.ReportPDF}); !errors.Is(err, app.ErrNoReport) {
		t.Error(err)
	}
	if _, err := ws.Export(ctx, app.ExportOptions{What: "../x"}); err == nil {
		t.Error("that is not a format")
	}
	_, err := ws.Case().SaveReport(ctx, "agent", app.ReportText{Summary: "By the agent"})
	must(t, err)
	if _, err := ws.Export(ctx, app.ExportOptions{What: app.ReportPDF}); !errors.Is(err, app.ErrNoReport) {
		t.Error("what the agent wrote was exported:", err)
	}
	// The finding needs review, so only its number may be there.
	head, err := ws.Case().VerifyLog(ctx)
	must(t, err)
	x, files := exported(t, ws, app.ExportOptions{What: app.EverythingZip})
	for name, text := range files {
		if name != filepath.Base(x.Path) && strings.Contains(text, "Tomcat out of date") {
			t.Errorf("%s holds a finding that nobody confirmed", name)
		}
	}
	if !strings.Contains(strings.Join(x.Notes, "\n"), "Left out: F-001, because nobody has confirmed it") || files["report.pdf"] != "" || !strings.Contains(files["findings.csv"], head) {
		t.Errorf("%q", x.Notes)
	}

	must(t, ws.MoveFinding(ctx, 1, 1, 0))
	_, err = ws.SaveReport(ctx, app.ReportText{Summary: "By a person"})
	must(t, err)
	must(t, ws.KeepReport(ctx, app.ReportText{Summary: "Not saved yet"}))
	gone := save(t, ws, casefile.Note, "to be deleted")
	must(t, evidence.Delete(ctx, ws.Case(), gone.Number, "operator", "personal data of somebody"))
	picture := save(t, ws, casefile.Screenshot, "\x89PNG\r\n\x1a\n\x00\x00")
	changed := save(t, ws, casefile.Note, "to be changed")
	must(t, os.WriteFile(filepath.Join(ws.Case().Dir(), "evidence", changed.File), []byte("something else"), 0o600))
	for _, f := range app.ExportFormats {
		head, err := ws.Case().VerifyLog(ctx)
		must(t, err)
		x, files := exported(t, ws, app.ExportOptions{What: f.ID})
		all := strings.Join(slices.Collect(maps.Values(files)), "\n")
		if !strings.Contains(strings.Join(strings.Fields(all), ""), head) {
			t.Errorf("%s does not hold the latest hash of the log", f.ID)
		}
		if strings.Contains(all, "Not saved yet") || strings.Contains(all, "to be deleted") || strings.Contains(all, "something else") || strings.Contains(all, "personal data") {
			t.Errorf("%s holds too much", f.ID)
		}
		b, err := os.ReadFile(x.Path)
		must(t, err)
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != x.SHA256 {
			t.Errorf("%s has another hash", f.ID)
		}
		if info, err := os.Stat(x.Path); err != nil || info.Mode() != 0o600 || filepath.Dir(x.Path) != filepath.Join(ws.Case().Dir(), "exports") {
			t.Errorf("%s %v %v", x.Path, info, err)
		}
	}
	x, files = exported(t, ws, app.ExportOptions{What: app.EverythingZip})
	delete(files, filepath.Base(x.Path))
	want := []string{"evidence/E-001.txt", "evidence/E-002.txt", "findings.csv", "findings.json", "findings.md", "manifest.json", "report.html", "report.md", "report.pdf"}
	if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	var m export.Manifest
	must(t, json.Unmarshal([]byte(strings.TrimPrefix(files["manifest.json"], "manifest.json\n")), &m))
	if len(m.Deleted) != 1 || m.Deleted[0].What != gone.ID() || len(m.LeftOut) != 2 || m.LeftOut[0].What != picture.ID() || !strings.Contains(m.LeftOut[1].Why, "changed") {
		t.Errorf("%+v", m)
	}
	for _, e := range m.Files {
		if e.SHA256 == "" || e.Original == "" || e.Changed != (e.SHA256 != e.Original) {
			t.Errorf("%+v", e)
		}
	}
	// Without hiding everything is as it was saved, also what is not text.
	_, files = exported(t, ws, app.ExportOptions{What: app.EvidenceZip, Secrets: true})
	if got := strings.TrimPrefix(files["evidence/"+picture.ID()+".txt"], "evidence/"+picture.ID()+".txt\n"); got != "\x89PNG\r\n\x1a\n\x00\x00" {
		t.Errorf("%q", got)
	}
}

func TestNothingElseIsExported(t *testing.T) {
	ws := connected(t)
	must(t, ws.MoveFinding(ctx, 1, 1, 0))
	_, err := ws.SaveReport(ctx, app.ReportText{Summary: "Hello"})
	must(t, err)
	dir := ws.Case().Dir()
	must(t, os.WriteFile(filepath.Join(dir, ".rogue", "vpn", "client.ovpn"), []byte("client\nremote vpn.acme.test"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "evidence", "stray.txt"), []byte("stray"), 0o600))
	must(t, ws.AddCredentialForTest("door", known))
	_, files := exported(t, ws, app.ExportOptions{What: app.EverythingZip, Secrets: true})
	allowed := regexp.MustCompile(`^(?:report\.(?:pdf|html|md)|findings\.(?:csv|json|md)|evidence/E-[0-9]+\.txt|manifest\.json|acme-everything\.zip)$`)
	for name, text := range files {
		if !allowed.MatchString(name) || strings.Contains(text, "vpn.acme.test") || strings.Contains(text, known) || strings.Contains(text, "SQLite format") || strings.Contains(text, "stray") {
			t.Errorf("%s is in the zip", name)
		}
	}
}

func TestHostileTextInExports(t *testing.T) {
	ws := connected(t)
	bad := "=HYPERLINK(\"http://evil.test\")\x1b]0;x\a<script>alert(1)</script>[x](http://evil.test)\u202e|" + strings.Repeat("W", 3000)
	_, err := ws.SaveFinding(ctx, app.FindingDraft{Title: "=1+1 <b>\u202e", Summary: bad, Fix: bad, Severity: "low", Evidence: []int64{2}})
	must(t, err)
	must(t, ws.MoveFinding(ctx, 2, 1, 0))
	save(t, ws, casefile.Import, bad)
	bad, _ = app.PlainText(bad)
	_, err = ws.SaveReport(ctx, app.ReportText{Title: bad[:60], Summary: bad, Method: bad, Findings: bad, Well: bad})
	must(t, err)
	_, files := exported(t, ws, app.ExportOptions{What: app.EverythingZip})
	for name, text := range files {
		if strings.HasSuffix(name, ".pdf") || strings.HasSuffix(name, ".zip") {
			continue
		}
		if i := strings.IndexFunc(text, func(r rune) bool { return r != '\n' && r != '\t' && export.Hidden(r) }); i >= 0 {
			t.Errorf("%s holds the hidden character %q", name, text[i:i+3])
		}
	}
	if strings.Contains(files["report.html"], "<script") || strings.Contains(files["report.html"], "<b>") {
		t.Error("the page holds a tag from a target")
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(files["findings.csv"], "findings.csv\n"))).ReadAll()
	must(t, err)
	for _, r := range rows {
		for _, c := range r {
			if c != "" && strings.ContainsAny(c[:1], "=+-@") {
				t.Errorf("a cell is a formula: %.40s", c)
			}
		}
	}
}

func TestAWorkspaceNamedLikeAPath(t *testing.T) {
	for name, want := range map[string]string{"../../etc/passwd": "etc-passwd", "": "workspace", "\x1b[2J": "2j", "pass" + "word=hunter2": "password-hidden", strings.Repeat("a", 300): strings.Repeat("a", 60)} {
		if got := app.ExportName(name); got != want {
			t.Errorf("%q gives %q", name, got)
		}
	}
}
