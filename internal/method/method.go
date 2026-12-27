// Package method holds what a careful tester checks on a target, as data, and
// works out which of it a case already proves. It never starts anything: a step
// that would reach a target only names what to do.
package method

import (
	"cmp"
	"slices"
	"strconv"
)

// Item is one thing to check.
type Item struct {
	ID    string // saved with what a person ticked, so it never changes
	Title string
	Means string // why it matters, and for a step what to do
	Tick  string // how Rogue ticks it, or "" if only a person can
	check func(Facts) Result
}

// ByHand reports whether no saved fact can prove the item.
func (i Item) ByHand() bool { return i.check == nil }

// Group is a stage of the work.
type Group struct {
	Title string
	Items []Item
}

// List is a checklist for one kind of target.
type List struct {
	Name   string
	Groups []Group
}

// Port is an open port of the target.
type Port struct {
	Name     string // such as 8080/tcp
	Product  string // what answers, or "" if nobody knows
	Evidence string // it was seen in
	Web      bool
	Print    string // the evidence that says what a web server runs on
	Looked   string // the evidence, or the finding, about this port alone
}

// Finding is a finding about the target.
type Finding struct {
	ID       string
	Settled  bool // a person confirmed it, or it is fixed
	Evidence bool // it has some that is still there
}

// Facts is what a case holds about one target. Each piece of evidence in it
// comes from work that finished and was not blocked, and is still there.
type Facts struct {
	Scan      string // the first look at its ports
	AllPorts  string
	Lookup    string
	Page      string
	Tech      string
	Discovery string
	Issues    string // the last check for known issues
	Leads     int    // what tools reported that nobody has looked at yet
	Ports     []Port
	Findings  []Finding
	Report    string // the last saved version
}

// Result is what the facts say about an item.
type Result struct {
	Done  bool
	Proof string   // evidence, a finding or a report version
	Now   string   // for one that is not done: how far it is
	Left  []string // what is still to do
}

// Check works out what the facts prove. An item for a person is never proved.
func (i Item) Check(f Facts) Result {
	if i.check == nil {
		return Result{}
	}
	return i.check(f)
}

// Find returns the item with this ID.
func Find(id string) (Item, bool) {
	for _, l := range Lists {
		for _, g := range l.Groups {
			for _, i := range g.Items {
				if i.ID == id {
					return i, true
				}
			}
		}
	}
	return Item{}, false
}

// proved is an item that one piece of evidence proves.
func proved(pick func(Facts) string) func(Facts) Result {
	return func(f Facts) Result {
		if p := pick(f); p != "" {
			return Result{Done: true, Proof: p}
		}
		return Result{Now: "not yet"}
	}
}

// each is an item that must hold for every port that counts. With no such port
// it proves nothing: nobody may have looked.
func each(counts func(Port) bool, none string, pick func(Port) string) func(Facts) Result {
	return func(f Facts) Result {
		var r Result
		all := 0
		for _, p := range f.Ports {
			if !counts(p) {
				continue
			}
			all++
			if e := pick(p); e != "" {
				r.Proof = e
			} else {
				r.Left = append(r.Left, p.Name+" "+cmp.Or(p.Product, "not identified"))
			}
		}
		if all == 0 {
			return Result{Now: none}
		}
		if r.Done = len(r.Left) == 0; !r.Done {
			r.Proof, r.Now = "", strconv.Itoa(all-len(r.Left))+" of "+strconv.Itoa(all)
		}
		return r
	}
}

func anyPort(Port) bool { return true }

func version(p Port) string {
	if p.Product == "" {
		return ""
	}
	return p.Evidence
}

func issues(f Facts) Result {
	switch {
	case f.Leads > 0:
		return Result{Now: strconv.Itoa(f.Leads) + " waiting", Left: []string{"Look at what the tools reported, and write a finding or say why not."}}
	case f.Issues == "":
		return Result{Now: "not yet"}
	}
	return Result{Done: true, Proof: f.Issues}
}

func findings(good func(Finding) bool) func(Facts) Result {
	return func(f Facts) Result {
		if len(f.Findings) == 0 {
			return Result{Now: "none yet"}
		}
		var r Result
		for _, x := range f.Findings {
			if good(x) {
				r.Proof = x.ID
			} else {
				r.Left = append(r.Left, x.ID)
			}
		}
		if r.Done = len(r.Left) == 0; !r.Done {
			r.Proof, r.Now = "", strconv.Itoa(len(f.Findings)-len(r.Left))+" of "+strconv.Itoa(len(f.Findings))
		}
		return r
	}
}

// Names lists the lists.
func Names() (out []string) {
	for _, l := range Lists {
		out = append(out, l.Name)
	}
	return out
}

// Has reports whether an item is on a list.
func (l List) Has(id string) bool {
	return slices.ContainsFunc(l.Groups, func(g Group) bool {
		return slices.ContainsFunc(g.Items, func(i Item) bool { return i.ID == id })
	})
}
