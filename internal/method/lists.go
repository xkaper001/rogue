package method

// Lists holds the checklists: one for a machine and its services, one for a web
// app. The same target can have both.
var Lists = []List{{Name: "Network", Groups: []Group{
	{"Look around", []Item{
		{ID: "scan", Title: "First scan saved", Means: "A scan shows which doors of a machine are open. Everything else on this list builds on it.",
			Tick: "a scan of this target has finished and is saved", check: proved(func(f Facts) string { return f.Scan })},
		lookup("DNS checked"),
		{ID: "all_ports", Title: "All ports covered", Means: "A normal scan looks at about a thousand common ports. Services on unusual ports are easy to miss, and often forgotten by their owner too. The action is a full port scan.",
			Tick: "a scan of all 65,535 TCP ports has finished", check: proved(func(f Facts) string { return f.AllPorts })},
	}},
	{"Understand the services", []Item{
		{ID: "versions", Title: "Versions identified", Means: "Known problems belong to a program and a version. Without them you can only guess.",
			Tick: "it knows which program answers on every open port", check: each(anyPort, "no open port yet", version)},
		{ID: "web_servers", Title: "Web servers fingerprinted", Means: "A web server usually tells what it is built with. That says where to look next. The action is a web fingerprint.",
			Tick: "every web server on this target has been fingerprinted", check: each(func(p Port) bool { return p.Web }, "no web server yet", func(p Port) string { return p.Print })},
		{ID: "every_port", Title: "Every open port looked at", Means: "Each open service should be opened or checked at least once, so nothing gets missed.",
			Tick: "each open port has its own evidence", check: each(anyPort, "no open port yet", func(p Port) string { return p.Looked })},
	}},
	{"Check for problems", []Item{encryption, knownIssues, confirmed, passwords}},
	finish,
}}, {Name: "Web app", Groups: []Group{
	{"Look around", []Item{
		lookup("Address looked up"),
		{ID: "page", Title: "First page saved", Means: "The first page shows what the app is, and is the evidence that it was there. The action is a page check.",
			Tick: "a page of this target is saved", check: proved(func(f Facts) string { return f.Page })},
		{ID: "technologies", Title: "Technologies identified", Means: "The framework and the programs behind an app say which problems are likely. The action is a web fingerprint.",
			Tick: "a web fingerprint of this target has finished", check: proved(func(f Facts) string { return f.Tech })},
		{ID: "unlinked", Title: "Pages that aren’t linked looked for", Means: "Old versions, backups and admin pages often stay online without a link. Looking for them sends many requests, so check that the client agrees. The action is content discovery.",
			Tick: "content discovery has finished", check: proved(func(f Facts) string { return f.Discovery })},
	}},
	{"Understand the app", []Item{
		{ID: "roles", Title: "Sign-in and roles written down", Means: "Write down how people sign in and which roles there are, such as visitor, customer and administrator. You need it to test who may see what."},
		{ID: "forms", Title: "Forms and inputs listed", Means: "Everything a visitor can send is a place to test: forms, search, uploads, and values in addresses."},
		{ID: "services", Title: "Other services it talks to listed", Means: "Apps use services for payments, mail or files. They usually belong to somebody else, so they need their own permission before you touch them."},
	}},
	{"Check for problems", []Item{encryption,
		{ID: "headers", Title: "Security headers reviewed", Means: "Some headers tell the browser to protect visitors, for example from another site showing this one in a frame. Read them in the evidence of a page check."},
		knownIssues,
		{ID: "access", Title: "Access control tested", Means: "Check that one person cannot see or change what belongs to another, and that a page for administrators is closed to everybody else. Use test accounts that the client gave you."},
		{ID: "input", Title: "Input handling tested", Means: "Check what the app does with text it doesn’t expect. This sends unusual requests, so do it only as far as the client agreed."},
		confirmed, passwords,
	}},
	finish,
}}}

var (
	encryption = Item{ID: "encryption", Title: "Encryption settings reviewed", Means: "Old versions of TLS and expired certificates let others read or change the traffic. Look at the certificate and at which versions are accepted, or note that nothing here is encrypted."}

	knownIssues = Item{ID: "known_issues", Title: "Known issues reviewed", Means: "A check for known issues compares what answers with public problems. It is often wrong, so somebody has to look at each result.",
		Tick: "a check for known issues has finished and nothing it reported is waiting", check: issues}

	confirmed = Item{ID: "confirmed", Title: "Findings confirmed", Means: "A finding is only a claim until a person has compared it with its evidence.",
		Tick: "there is a finding about this target and none still needs review", check: findings(func(f Finding) bool { return f.Settled })}

	passwords = Item{ID: "passwords", Title: "Password testing", Means: "Trying passwords can lock people out, so it needs the client’s clear permission. If there is none, skip this and write that down as the reason."}

	finish = Group{"Finish up", []Item{
		{ID: "evidence", Title: "Every finding has evidence", Means: "The client has to be able to see for themselves what you saw.",
			Tick: "every finding about this target has evidence that is still there", check: findings(func(f Finding) bool { return f.Evidence })},
		{ID: "cleaned", Title: "Anything we created is removed", Means: "Remove test accounts, uploaded files and changed settings, and say so in the report. Rogue cannot know what was left behind."},
		{ID: "report", Title: "Report saved", Means: "The report is what the client gets. Save a version, so that you can later see what you sent.",
			Tick: "a version of the report is saved", check: proved(func(f Facts) string { return f.Report })},
	}}
)

func lookup(title string) Item {
	return Item{ID: "dns", Title: title, Means: "Look up which addresses belong to a name. It shows whether the target is where the client thinks it is, and what else is on the same machine.",
		Tick: "a DNS lookup that is about this target has finished", check: proved(func(f Facts) string { return f.Lookup })}
}
