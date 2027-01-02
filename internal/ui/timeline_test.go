package ui

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

func scanned(at time.Time, host string, ports ...string) string {
	return strings.Replace(apptest.NmapXML(host, ports...), "<host>", `<host endtime="`+strconv.FormatInt(at.Unix(), 10)+`">`, 1)
}

func TestTimeline(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		day := 24 * time.Hour
		d.choose("Timeline")
		d.sees("What happened in this workspace")
		d.press("enter")
		d.sees("TODAY", "Workspace created")
		d.press("tab")
		d.sees("No changes yet")
		d.press("tab")
		d.sees("No notes yet")
		d.press("esc")
		d.importFile(scanned(time.Now().Add(-3*time.Hour), "10.0.0.5", "22 ssh OpenSSH", "80 http nginx", "3306 mysql MySQL"))
		d.press("y")
		time.Sleep(day)
		d.press("esc")
		d.importFile(scanned(time.Now().Add(-time.Hour), "10.0.0.5", "22 ssh OpenSSH", "80 http Apache"))
		d.press("y")
		time.Sleep(time.Hour)
		d.press("esc")
		d.importFile(scanned(time.Now(), "10.0.0.5", "22 ssh OpenSSH", "80 http Apache", "8080 http Tomcat"))
		d.press("y")
		d.press("f")
		d.answer("Old Tomcat")
		d.press("esc", "esc")

		d.choose("Timeline")
		d.press("enter", "n")
		d.sees("What do you want to note?")
		d.answer("Client confirmed testing may go on this evening")
		d.sees("Saved as E-004.", "Client confirmed testing", "YESTERDAY")
		d.picture("timeline-note")

		d.press("tab")
		d.sees("WHAT CHANGED", "NEW", "8080/tcp Tomcat", "THE SAME", "same versions as before")
		d.hides("Client confirmed testing may")
		d.press("v")
		d.sees("Compare E-003 with which earlier scan?", "E-002", "E-001")
		d.picture("timeline-compare")
		d.press("down", "enter")
		d.sees("DIFFERENT", "was nginx", "NOT SEEN THIS TIME", "3306/tcp MySQL", "This scan may not have looked. That doesn’t mean it’s closed.")
		d.picture("timeline-changes")
		d.press("enter")
		d.sees("E-003 Imported scan")

		d.choose("Timeline")
		d.press("enter", "tab", "tab")
		d.sees("Client confirmed testing")
		d.press("w", "w")
		d.sees("The agent", "Nothing matches")
		d.press("w", "w", "tab", "/")
		d.write("confirmed")
		d.press("enter")
		d.sees("1 event", "Client confirmed")
		d.hides("Workspace created")
		d.press("esc")
		d.sees("Workspace created")
		d.press("?")
		d.sees("WHY IT MATTERS")
	})
}

// In a small window the details are a screen of their own.
func TestTimelineInASmallWindow(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		for i, p := range []string{"80 http nginx", "443 https nginx"} {
			d.importFile(scanned(time.Now().Add(time.Duration(i)*time.Second), "10.0.0.5", p))
			d.press("y", "esc")
		}
		d.choose("Timeline")
		d.press("enter")
		d.size(60, 20)
		d.press("enter")
		d.sees("WHAT CHANGED", "NEW", "443/tcp")
		d.picture("timeline-small")
		d.size(60, 20)
		d.press("down", "down", "down", "down", "down", "down", "down", "down", "down")
		d.sees("NOT SEEN THIS TIME", "doesn’t mean it’s closed.")
		d.press("esc")
		d.sees("TODAY")
	})
}
