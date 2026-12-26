package scope

import "testing"

func TestMentions(t *testing.T) {
	for text, want := range map[string]bool{
		"bash -c 'nmap 10.0.0.5'":                 true,
		"bash -c 'nmap 10.0.0.0/24'":              true,
		"bash -c 'nmap 10.0.0.1-9'":               true,
		"bash -c 'nmap 10.0.0.1-10.0.0.20'":       true,
		"python3 -c 'go(\"http://10.0.0.5:80\")'": true,
		"bash -c 'nmap 167772165'":                true,
		"bash -c 'nmap 10.0.0.50'":                false,
		"bash -c 'nmap 10.0.1.0/24'":              false,
		"":                                        false,
	} {
		if got := Mentions(text, "10.0.0.5"); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	if !Mentions("sh -c 'curl APP.acme.test/x'", "app.acme.test") || Mentions("sh -c 'curl other.test'", "app.acme.test") || Mentions("x", "") {
		t.Error("names")
	}
}
