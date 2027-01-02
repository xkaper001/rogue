package app_test

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/casefile"
)

func laid(d app.Document) string {
	var b strings.Builder
	for _, l := range d.Laid {
		b.WriteString(l.String() + "\n")
	}
	return b.String()
}

// A layout is only for the screen. Everything else is as it was without one.
func TestALayoutChangesNothingElse(t *testing.T) {
	ws := connected(t)
	const text = "{\"url\":\"http://10.0.0.5/\",\"n\":1e400,\"n\":2}\n{\"b\":\"<x>&lt;\"}\n"
	e := save(t, ws, casefile.Import, text)
	file := filepath.Join(ws.Case().Dir(), "evidence", e.File)
	if _, err := os.Stat(file); err != nil {
		file = filepath.Join(ws.Case().Dir(), e.File)
	}
	o := app.ExportOptions{What: app.EvidenceZip, Secrets: true}
	_, before := exported(t, ws, o)
	ai, err := ws.EvidenceForAI(ctx, e.Number)
	must(t, err)

	d, err := ws.ReadLaidOut(ctx, e.Number)
	must(t, err)
	if want := "{\n  \"url\": \"http://10.0.0.5/\",\n  \"n\": 1e400,\n  \"n\": 2\n}\n{\n  \"b\": \"<x>&lt;\"\n}\n"; laid(d) != want {
		t.Fatalf("%s", laid(d))
	}
	if got := strings.Join(d.Original, "\n") + "\n"; got != text {
		t.Errorf("the original is %q", got)
	}
	plain, err := ws.Read(ctx, e.Number)
	must(t, err)
	if plain.Laid != nil || !slices.Equal(plain.Original, d.Original) || !slices.Equal(plain.Reader, d.Reader) || d.Parsed {
		t.Errorf("%+v", plain)
	}

	now, err := ws.EvidenceForAI(ctx, e.Number)
	must(t, err)
	if !slices.Equal(ai, now) || !strings.Contains(strings.Join(ai, "\n"), strings.TrimSpace(text)) {
		t.Errorf("the AI gets %q", now)
	}
	_, after := exported(t, ws, o)
	name := "evidence/" + e.ID() + ".txt"
	if after[name] != name+"\n"+text || before[name] != after[name] || len(before) != len(after) {
		t.Errorf("exported %q from %v", after[name], slices.Collect(maps.Keys(after)))
	}
	b, err := os.ReadFile(file)
	must(t, err)
	if sum := sha256.Sum256(b); string(b) != text || hex.EncodeToString(sum[:]) != e.SHA256 {
		t.Errorf("the file holds %q", b)
	}
}

func TestACredentialStaysHiddenInALayout(t *testing.T) {
	ws := connected(t)
	secret := "Zebra" + "crossing77"
	must(t, ws.AddCredentialForTest("door", secret))
	e := save(t, ws, casefile.Import, `{"user":"bob","word":"`+secret+`","again":["x`+secret+`y"]}`)
	d, err := ws.ReadLaidOut(ctx, e.Number)
	must(t, err)
	if want := "{\n  \"user\": \"bob\",\n  \"word\": \"{{cred:door}}\",\n  \"again\": [\n    \"x{{cred:door}}y\"\n  ]\n}\n"; laid(d) != want || !d.Hidden {
		t.Errorf("%v\n%s", d.Hidden, laid(d))
	}
}
