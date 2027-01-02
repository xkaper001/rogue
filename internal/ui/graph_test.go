package ui

import (
	"testing"

	"github.com/xkaper001/rogue/internal/app/apptest"
)

// network fills a workspace with things that are connected.
func (d *driver) network() {
	d.t.Helper()
	d.world.Name("app.acme.test", "10.0.0.5")
	d.world.Answer("dig", "app.acme.test. 300 IN A 10.0.0.5\n")
	d.create()
	d.choose("app.acme.test")
	d.press("r", "y")
	d.sees("DNS lookup")
	d.press("enter", "enter")
	d.sees("DNS lookup on app.acme.test is done")
	d.importFile(apptest.NmapXML("10.0.0.5", "22 ssh OpenSSH", "80 http nginx", "443 https nginx", "3306 mysql MySQL", "5432 postgresql PostgreSQL", "8080 http Tomcat"))
	d.press("y", "end", "f")
	d.answer("Tomcat out of date")
	d.answer("It is version 9.0.30")
	d.press("enter", "enter", "ctrl+s")
}

func TestGraphShowsHowThingsAreConnected(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.network()
		d.choose("Graph")
		d.sees("How the names, machines, services and findings here are connected.")
		d.press("enter")
		d.sees("DOMAINS", "10 of 10 items", "2 more ports", "× excluded", "app.acme.test", "Leads to 10.0.0.5.")
		d.press("right", "right", "down", "down", "down")
		d.sees("› 2 more ports", "enter shows them")
		d.press("enter")
		d.sees("3306/tcp mysql", "5432/tcp postgresql")
		d.hides("more ports")
		d.press("down", "p")
		d.sees("5432/tcp postgresql pinned") // it is at the top now
		d.press("p", "end", "p")
		d.sees("8080/tcp http pinned", "on 10.0.0.5", "evidence E-002", "Is offered by 10.0.0.5, has the finding F-001")
		d.picture("graph")
		d.press("l")
		d.sees("└ 8080/tcp http pinned", "as a map")
		d.picture("graph-list")
		d.press("l", "f")
		d.write("tomcat")
		d.press("enter")
		d.sees("4 of 10 items", "F-001")
		d.hides("OpenSSH", "excluded ┆")
		d.press("right", "enter")
		d.sees("Tomcat out of date", "Does the evidence support this?")
		d.choose("Graph")
		d.press("enter", "/")
		d.write("zzz")
		d.press("enter")
		d.sees("Nothing matches")
		d.press("esc", "?")
		d.sees("WHY IT MATTERS")
	})
}

func TestPath(t *testing.T) {
	drive(t, func(_ *testing.T, d *driver) {
		d.create()
		d.choose("Graph")
		d.press("enter", "tab")
		d.sees("No path", "Nothing in the case is connected yet.")
	})
	drive(t, func(_ *testing.T, d *driver) {
		d.network()
		d.choose("Graph")
		d.press("enter", "right", "right", "end", "right", "tab")
		d.sees("WHAT THIS SHOWS", "The name app.acme.test leads to 10.0.0.5, which offers Tomcat on port 8080/tcp, where F-001 was found.",
			"DNS lookup", "Every step has saved evidence. F-001 still needs your review before it goes in the report.")
		d.press("right", "right")
		d.picture("graph-path")
		d.press("left", "e")
		d.sees("E-002 Imported scan")
		d.choose("Graph")
		d.press("enter", "tab", "t")
		d.sees("To where?")
		d.write("mysql")
		d.hides("app.acme.test  in scope")
		d.press("enter")
		d.sees("MySQL on port 3306/tcp")
		d.press("f")
		d.sees("From where?")
		d.hides("10.0.0.10")
		d.write("f-001")
		d.press("enter", "enter")
		d.sees("› 8080/tcp")
	})
}
