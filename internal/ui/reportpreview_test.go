package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/xkaper001/rogue/internal/app"
)

const sampleProse = "We looked at **one** machine:\n\n- the *web* server\n- the SSH server\n\n| Port | What |\n|---|---|\n| 22 | SSH |\n| 8080 | Tomcat |\n\n> Update Tomcat first.\n\nWe ran `nmap -sV 10.0.0.5`, see [the guide](http://guide.test/nmap)."

// Only the preview is drawn as Markdown. What is written, kept and exported
// stays as it was typed.
func TestThePreviewIsMarkdown(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.found()
		d.choose("Report")
		d.press("enter", "enter")
		d.send(tea.PasteMsg{Content: sampleProse})
		d.press("esc")
		d.sees("**one**", "| 22 | SSH |")
		d.press("p")
		d.sees("We looked at one machine:", "• the web server", "│ Update Tomcat first.", "We ran nmap -sV 10.0.0.5, see the guide http://guide.test/nmap.")
		d.hides("**", "*web*", "`", "](")
		d.picture("report-markdown")
		d.press("p", "enter")
		d.sees("**one**", "`nmap -sV 10.0.0.5`")
		d.press("esc", "ctrl+s")
		if r := d.m.work.report; r.text.Summary != sampleProse || r.data.Last() == nil || r.data.Last().Text.Summary != sampleProse {
			t.Errorf("%q", r.text.Summary)
		}
		f, err := d.m.work.ws.Export(t.Context(), app.ExportOptions{What: app.ReportMarkdown})
		if err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(filepath.Clean(f.Path))
		if err != nil || !strings.Contains(strings.ReplaceAll(string(text), `\`, ""), "**one**") {
			t.Errorf("%s, %v", text, err)
		}
	})
}

func TestThePreviewOfHostileText(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.choose("Report")
		d.press("enter")
		for name, text := range hostile {
			// As the agent could have written it, past every check of the editor.
			d.m.work.report.text.Summary, d.m.work.report.text.Well = text, "Nothing."
			d.press("p")
			d.safe("preview of " + name)
			d.press("pgdown")
			d.safe("preview of " + name + ", further down")
			d.press("p")
		}
	})
}

// A long text is drawn once, and not while keys wait.
func TestThePreviewIsDrawnOnce(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.create()
		d.choose("Report")
		d.press("enter")
		r := d.m.work.report
		r.text.Summary = strings.Repeat("Some **bold** words. ", 3000)
		_, cmd := d.m.Update(named["enter"]) // any key
		d.run(cmd)
		d.settle()
		d.press("esc")
		time.Sleep(settle)
		_, cmd = d.m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
		if d.sees("**bold**"); !r.sections.working {
			t.Error("it was drawn on the spot")
		}
		d.run(cmd)
		d.settle()
		d.hides("**bold**")
		first := &r.sections.rows[r.text.Summary][0]
		d.press("down", "pgdown", "end", "home")
		if &r.sections.rows[r.text.Summary][0] != first {
			t.Error("it was drawn again")
		}
		d.size(100, 30)
		if d.hides("**bold**"); r.sections.drawn.w != 96 {
			t.Error(r.sections.drawn.w)
		}
	})
}
