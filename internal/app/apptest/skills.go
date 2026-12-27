package apptest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/skills"
)

// Guide is a made-up skill with one guide.
type Guide struct{ Name, Title, About, Risk, Server string }

type pages map[string]string

func (p pages) RoundTrip(r *http.Request) (*http.Response, error) {
	res := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(p[r.URL.Path])), Header: http.Header{}, Request: r}
	if _, ok := p[r.URL.Path]; !ok {
		res.StatusCode, res.Status = http.StatusNotFound, "404 Not Found"
	}
	return res, nil
}

// Skills gives the app a signed list of these guides. It uses no network.
func (w *World) Skills(t *testing.T, list ...Guide) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := pages{}
	var plugins []map[string]any
	for _, g := range list {
		text := "# " + g.Title + "\n\n" + g.About + "\n"
		file := "skills/" + g.Name + "/SKILL.md"
		p["/"+g.Name+"/"+file] = text
		sum := sha256.Sum256([]byte(text))
		x := map[string]any{"name": g.Name, "displayName": g.Title, "version": "1.0.0", "description": g.About, "risk": g.Risk, "baseUrl": "https://skills.example/" + g.Name,
			"skills": []any{map[string]any{"name": g.Name, "description": g.About, "risk": g.Risk}},
			"files":  []any{map[string]any{"path": file, "sha256": hex.EncodeToString(sum[:]), "size": len(text)}}}
		if g.Server != "" {
			x["mcp"] = []string{g.Server}
		}
		plugins = append(plugins, x)
	}
	b, err := json.Marshal(map[string]any{"schema": 1, "generated": "2026-12-22T15:17:28Z", "plugins": plugins})
	if err != nil {
		t.Fatal(err)
	}
	p["/index.json"] = string(b)
	p["/index.json.sig"] = `{"sig":"` + base64.StdEncoding.EncodeToString(ed25519.Sign(key, b)) + `"}`
	w.App.SkillStore = &skills.Store{Dir: t.TempDir(), Keys: []ed25519.PublicKey{public}, URL: "https://skills.example/index.json", Client: &http.Client{Transport: p}}
}
