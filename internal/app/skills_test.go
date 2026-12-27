package app_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
	"github.com/xkaper001/rogue/internal/skills"
)

func TestAddingBurpBringsItsSkills(t *testing.T) {
	w := apptest.New(t)
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const guide = "# Burp\nRead the history first.\n"
	files := map[string]string{"/burp/skills/burp-web/SKILL.md": guide}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, files[r.URL.Path]) }))
	defer site.Close()
	sum := sha256.Sum256([]byte(guide))
	files["/index.json"] = fmt.Sprintf(`{"schema":1,"generated":"2026-12-22T15:17:28Z","plugins":[{"name":"burp","displayName":"Burp","version":"1.0.0","risk":"active","mcp":["burp"],
		"baseUrl":"%s/burp","skills":[{"name":"burp-web","risk":"active"}],"files":[{"path":"skills/burp-web/SKILL.md","sha256":"%s","size":%d}]}]}`, site.URL, hex.EncodeToString(sum[:]), len(guide))
	files["/index.json.sig"] = `{"sig":"` + base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(files["/index.json"]))) + `"}`
	w.App.SkillStore = &skills.Store{Dir: t.TempDir(), Keys: []ed25519.PublicKey{public}, URL: site.URL + "/index.json", Client: site.Client()}

	check := func(want bool) {
		t.Helper()
		if err := w.App.ServerSkills(ctx); err != nil {
			t.Fatal(err)
		}
		list, _, err := w.App.Skills()
		if have := len(list) == 1 && list[0].Have && list[0].On; err != nil || have != want {
			t.Errorf("%+v, %v", list, err)
		}
	}
	helper(t, w) // about this one there are no skills
	check(false)
	w.Server.Has("send_http1_request")
	d := app.NewServerDraft()
	if err := w.App.SetServerKind(&d.Server, app.Burp); err != nil {
		t.Fatal(err)
	}
	if _, err := w.App.CheckServer(ctx, &d.Server); err != nil {
		t.Fatal(err)
	}
	if err := w.App.AddServer(d.Server); err != nil {
		t.Fatal(err)
	}
	check(true)
}
