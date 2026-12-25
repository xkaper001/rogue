package casefile

import (
	"strings"
	"testing"
)

func TestDeletingEvidenceReachesTheRestOfTheCase(t *testing.T) {
	c := newCase(t)
	add := func(file string) int64 {
		t.Helper()
		e, err := c.AddEvidence(ctx, "operator", NewEvidence{Kind: Output}, file, strings.Repeat("a", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		return e.Number
	}
	one, two := add("one"), add("two") // rows 1 and 2
	exec(t, c, "INSERT INTO assets (id, kind, value, first_seen, last_seen) VALUES (1, 'host', '10.0.0.5', 1, 1), (2, 'domain', 'a.test', 1, 1), (3, 'host', '10.0.0.6', 1, 1)")
	exec(t, c, "INSERT INTO services (id, asset, port, protocol) VALUES (1, 1, 80, 'tcp'), (2, 1, 443, 'tcp')")
	exec(t, c, `INSERT INTO service_observations (service, state, seen_at, evidence, basis) VALUES
		(1, 'open', 1, 1, 'observed'), (2, 'open', 1, 1, 'observed'), (2, 'open', 2, 2, 'observed')`)
	exec(t, c, "INSERT INTO associations (domain, address, evidence, state) VALUES (2, 1, 1, 'pending'), (2, 3, 1, 'allowed')")
	exec(t, c, "INSERT INTO web_pages (asset, url, evidence) VALUES (1, 'http://10.0.0.5/', 1)")
	exec(t, c, "INSERT INTO leads (evidence, title, severity) VALUES (1, 'x', 'low'), (2, 'y', 'low')")
	exec(t, c, `INSERT INTO findings (id, number, written_by, title, severity, state) VALUES
		(1, 1, 'agent', 'uses one', 'low', 'confirmed'), (2, 2, 'agent', 'uses two', 'low', 'confirmed')`)
	exec(t, c, "INSERT INTO finding_evidence (finding, evidence) VALUES (1, 1), (2, 2)")
	exec(t, c, "INSERT INTO chats (id) VALUES (1)")
	exec(t, c, "INSERT INTO chat_turns (id, chat, role, text, at) VALUES (1, 1, 'agent', 'hi', 1)")
	exec(t, c, "INSERT INTO tool_calls (id, turn, tool, input, result) VALUES (1, 1, 'get_evidence', 'E-001', 'secret'), (2, 1, 'get_evidence', 'E-002', 'fine')")
	exec(t, c, "INSERT INTO tool_call_evidence VALUES (1, 1), (2, 2)")
	exec(t, c, "INSERT INTO graph_nodes (id, type, label, record) VALUES (1, 'host', 'a', 'a'), (2, 'service', 'b', 'b')")
	exec(t, c, "INSERT INTO graph_links (from_node, to_node, label, confidence, evidence) VALUES (1, 2, 'runs', 1, 1)")

	if err := c.DeleteEvidence(ctx, one, "operator", "the client asked"); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		"SELECT count(*) FROM service_observations":                                        1,
		"SELECT count(*) FROM services":                                                    1, // port 443 was also seen in E-002
		"SELECT count(*) FROM associations":                                                1, // a person's decision stays
		"SELECT count(*) FROM web_pages":                                                   0,
		"SELECT count(*) FROM leads":                                                       1,
		"SELECT count(*) FROM graph_links":                                                 0,
		"SELECT count(*) FROM findings WHERE id = 1 AND state = 'needs_review'":            1,
		"SELECT count(*) FROM findings WHERE id = 2 AND state = 'confirmed'":               1,
		"SELECT count(*) FROM finding_revisions WHERE finding = 1":                         1,
		"SELECT count(*) FROM tool_calls WHERE result LIKE '%secret%'":                     0,
		"SELECT count(*) FROM tool_calls WHERE result = 'fine'":                            1,
		"SELECT count(*) FROM evidence":                                                    2,
		"SELECT count(*) FROM log WHERE event = 'evidence_deleted' AND actor = 'operator'": 1,
	} {
		if got := count(t, c, q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	if e, err := c.Evidence(ctx, two); err != nil || !e.DeletedAt.IsZero() {
		t.Errorf("E-002 was touched: %+v, %v", e, err)
	}
	if _, err := c.db.Exec("DELETE FROM evidence"); err == nil {
		t.Error("the record of evidence was deleted")
	}
	if _, err := c.db.Exec("UPDATE evidence SET sha256 = ?", strings.Repeat("b", 64)); err == nil {
		t.Error("a saved hash was changed")
	}
	if _, err := c.Evidence(ctx, 99); err == nil {
		t.Error("found evidence that does not exist")
	}
}

func TestSearchTakesAnyText(t *testing.T) {
	c := newCase(t)
	if _, err := c.AddEvidence(ctx, "operator", NewEvidence{Kind: Note, SearchText: "Apache Tomcat/9.0.30 on 8080"}, "f", strings.Repeat("a", 64), 1); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]int{"tomc": 1, "tomcat 8080": 1, "9.0.30": 1, "nginx": 0, `"`: 0, "AND OR NOT": 0, "*": 0, "a:b (": 0, "": 0, "text:tomcat": 0} {
		if hits, err := c.Search(ctx, text); err != nil || len(hits) != want {
			t.Errorf("Search(%q) = %v, %v; want %d", text, hits, err, want)
		}
	}
}
