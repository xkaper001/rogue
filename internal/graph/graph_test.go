package graph

import "testing"

func TestGraph(t *testing.T) {
	host := func(s string) Node { return Node{Host, s} }
	link := func(a, b string) Link { return Link{host(a), host(b), "leads to", "E-001"} }
	// a loop, a long way round and something apart
	g := New([]Link{link("a", "b"), link("b", "c"), link("c", "a"), link("c", "d"), link("x", "y"), link("a", "a")})
	p, ok := g.Shortest(host("a"), host("d"))
	if !ok || len(p.Links) != 2 {
		t.Errorf("%+v", p)
	}
	if _, ok := g.Shortest(host("a"), host("x")); ok {
		t.Error("there is no such path")
	}
	if got := g.Reach(host("a"), 1); len(got) != 2 {
		t.Errorf("%+v", got)
	}
	if got := g.Find("B"); len(got) != 1 || got[0] != host("b") {
		t.Error(got)
	}
	var chain []Link
	for i := range 20 {
		chain = append(chain, link(string(rune('a'+i)), string(rune('b'+i))))
	}
	if got := New(chain).Reach(host("a"), 100); len(got) != MostHops {
		t.Errorf("went %d far", len(got))
	}
	if s := link("a", "b").String(); s != "a leads to: host b (E-001)" {
		t.Error(s)
	}
}
