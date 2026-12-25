package cmdscan

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/xkaper001/rogue/internal/scope"
)

// Nothing an agent or a target file holds may keep the scanner busy for long.
func TestStaysQuick(t *testing.T) {
	e := env(t)
	var hosts, tail strings.Builder
	for i := range 60000 {
		fmt.Fprintf(&hosts, "192.0.%d.%d\n", i/256, i%256)
		tail.WriteString("10.0.0.5\n")
	}
	tail.WriteString("10.0.0.10\n")
	read := e.ReadFile
	e.ReadFile = func(name string) ([]byte, error) {
		switch name {
		case "many.txt":
			return []byte(hosts.String()), nil
		case "tail.txt":
			return []byte(tail.String()), nil
		}
		return read(name)
	}
	repeat := func(s string) string { return strings.Repeat(s, (maxCommand-100)/len(s)) }
	for name, cmd := range map[string]string{
		"many sites":    "curl " + repeat("'http://10.0.[0-31].[0-31]/' "),
		"many hosts":    "nmap " + repeat("*.*.*.5 "),
		"big file":      "nmap -iL many.txt",
		"nested shells": repeat("(") + "nmap 10.0.0.5",
		"nested $()":    "echo " + repeat("$("),
		"braces":        "nmap " + repeat("{a,b}"),
		"dots":          "mytool " + repeat("1."),
		"dashes":        "mytool " + repeat("1.1-"),
		"colons":        "mytool " + repeat("a:"),
		"statements":    repeat("nmap 10.0.0.5;"),
		"pipes":         "echo " + repeat("|echo "),
	} {
		start := time.Now()
		Scan(cmd, e)
		took := time.Since(start)
		t.Logf("%-14s %v", name, took.Round(time.Millisecond))
		// Without the race detector each takes well under a second.
		if took > 15*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
	// Stopping early must not hide an exclusion further down.
	if r := Scan("nmap -iL tail.txt", e); r.Verdict != scope.Refused {
		t.Errorf("an exclusion at the end of a long file: %v", r.Verdict)
	}
}
