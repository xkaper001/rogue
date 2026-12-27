package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListingServers(t *testing.T) {
	s := newShell(t)
	out, _ := s.must(nil, "mcp", "list")
	has(t, out, "No servers yet")
	if out, _ = s.must(nil, "mcp", "list", "--json"); strings.TrimSpace(out) != "[]" {
		t.Errorf("%q", out)
	}
	list := `[{"id":"a","name":"Burp Suite","preset":"burp","address":"http://127.0.0.1:9876/mcp","token_id":"where-the-token-is",
		"tools":[{"name":"get_proxy_http_history","label":"passive","allowed":true},{"name":"send_to_intruder","label":"intrusive"},{"name":"set_user_options"}]},
		{"id":"b","name":"Helper","preset":"other","command":["helper","--now"],"tools":[{"name":"re\u001b[2Jad"}]}]`
	if err := os.WriteFile(filepath.Join(os.Getenv("ROGUE_HOME"), "servers.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = s.must(nil, "mcp", "list")
	has(t, out, "Burp Suite", "127.0.0.1:9876", "through Rogue's firewall", "1 of 2 allowed", "On in    0", "helper --now", "outside Rogue's firewall")
	asJSON, _ := s.must(nil, "mcp", "list", "--json")
	if strings.Contains(out+asJSON, "where-the-token-is") || strings.Contains(out+asJSON, "\x1b") {
		t.Errorf("%s%s", out, asJSON)
	}
	var got []MCPServer
	if err := json.Unmarshal([]byte(asJSON), &got); err != nil || len(got) != 2 || len(got[0].Tools) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	if x := got[0]; !x.Firewall || x.Tools[0] != (MCPTool{"get_proxy_http_history", "passive", true}) || x.Tools[1].Label != "intrusive" || got[1].Firewall {
		t.Errorf("%+v", got)
	}
	if _, _, err := s.rogue(nil, "mcp", "add"); err == nil {
		t.Error("servers can be added only in the screens")
	}
}
