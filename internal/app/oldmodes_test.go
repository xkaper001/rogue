package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/app"
	"github.com/xkaper001/rogue/internal/app/apptest"
)

// What the version with four modes saved, and what each name is now.
var oldModes = map[string]string{
	"Learn": app.Learn, "Direct": app.Plan, "Assist": app.Plan, "Autonomous": app.Auto,
	"": app.Plan, "autonomous": app.Plan, "Something else": app.Plan, // never Auto by mistake
}

func TestOldWorkspacesOpenInTheRightMode(t *testing.T) {
	for saved, want := range oldModes {
		w := apptest.New(t)
		w.Guard("10.0.0.10", "tcp", 1, 1000)
		ws := w.Workspace(t, app.Draft{Name: "acme", Targets: rules("10.0.0.0/24")})
		must(t, ws.Case().SetSetting(t.Context(), "operator", "mode", saved))
		folder := ws.Folder()
		must(t, ws.Close())
		again, err := w.App.Open(t.Context(), folder)
		must(t, err)
		must(t, again.Prepare(t.Context()))
		if again.Mode() != want || again.Agent().Busy || again.Busy() != 0 {
			t.Errorf("%q opens in %s, %+v", saved, again.Mode(), again.Agent())
		}
		if kept, err := again.Case().Setting(t.Context(), "mode"); err != nil || kept != saved {
			t.Errorf("%q was saved again as %q, %v", saved, kept, err)
		}
		if _, err := again.Case().VerifyLog(t.Context()); err != nil {
			t.Errorf("%q: %v", saved, err)
		}
		if saved == "Assist" {
			if got := story(timeline(t, again)); !strings.Contains(got, "Changed to Plan (then called Assist)") {
				t.Error(got)
			}
		}
		must(t, again.Close())
	}
}

func TestOldPreferencesGiveTheRightMode(t *testing.T) {
	for saved, want := range oldModes {
		w := apptest.New(t)
		must(t, w.App.SetStartMode(app.Learn))
		file := settingsFile(t)
		text, err := os.ReadFile(file)
		must(t, err)
		must(t, os.WriteFile(file, []byte(strings.Replace(string(text), `"Learn"`, `"`+saved+`"`, 1)), 0o600))
		if got := w.App.StartMode(); got != want {
			t.Errorf("%q is read as %s", saved, got)
		}
	}
}

func settingsFile(t *testing.T) string {
	t.Helper()
	found := ""
	must(t, filepath.WalkDir(os.Getenv("ROGUE_HOME"), func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "settings.json" {
			found = path
		}
		return err
	}))
	if found == "" {
		t.Fatal("there is no settings file")
	}
	return found
}
