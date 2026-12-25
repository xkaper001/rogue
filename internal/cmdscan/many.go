package cmdscan

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/xkaper001/rogue/internal/scope"
)

// This file tells one login from many: many passwords, or one login sent to many
// machines that may share accounts. Many can lock accounts, so the operator is
// asked first. When Rogue cannot tell, it counts as many.

// loginLists says, for tools Rogue does not otherwise know, whether these words
// make it try a list of passwords.
var loginLists = map[string]func(args []string) bool{
	"ncrack": always, "patator": always, "crowbar": always, "brutespray": always, "legba": always,
	"kerbrute": func(args []string) bool { return !slices.Contains(args, "userenum") },
	"medusa":   func(args []string) bool { return starts(args, "-P", "-U", "-C", "-e", "-H") },
	"wpscan":   func(args []string) bool { return starts(args, "-P", "--passwords") },
}

func always([]string) bool { return true }

func starts(args []string, names ...string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(a, n) })
	})
}

// repeaters run another command once for each line they read.
var repeaters = set("xargs parallel watch")

// tries reports whether a command may lock accounts.
func (s *scanner) tries(name string, args []string) bool {
	return s.spreads(name, args) || s.guesses(name, args)
}

// spreads reports whether a command sends one login to more than one machine.
func (s *scanner) spreads(name string, args []string) bool {
	name = path.Base(name)
	if name == "crackmapexec" || name == "cme" {
		name = "netexec"
	}
	if !set("curl wget ssh smbclient hydra netexec nxc")[name] {
		return false
	}
	quiet := &scanner{Env: s.Env}
	networkTools[name](quiet, args)
	if quiet.Effects&GuessesPasswords == 0 {
		return false
	}
	names, addrs := map[string]bool{}, map[string]uint64{}
	for _, t := range quiet.Targets {
		if t.Host != "" {
			names[t.Host] = true
		} else if t.Addrs != nil {
			addrs[t.Addrs.String()] = scope.Size(t.Addrs)
		}
	}
	machines := uint64(len(names))
	for _, n := range addrs {
		machines += n
	}
	switch {
	case slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--resolve") || a == "-I" || a == "--ip-address" }):
		machines -= min(1, uint64(len(names))) // these say where a name is
	case machines == 0:
		return name == "netexec" || name == "nxc" // its targets may be a range or a file
	}
	return machines > 1
}

// guesses reports whether a command may try many passwords.
func (s *scanner) guesses(name string, args []string) bool {
	quiet := &scanner{Env: s.Env} // reads the options again, and keeps nothing
	name = path.Base(name)
	switch name {
	case "hydra":
		opts, _ := quiet.read(name, hydraOptions, args)
		one := false
		if starts(args, "-M") { // a list of machines
			return true
		}
		for _, o := range opts {
			switch o.name {
			case "-L", "-P", "-C", "-x", "-e":
				return true
			case "-p":
				one = true
			}
		}
		return !one
	case "netexec", "nxc", "crackmapexec", "cme":
		return s.netexecList(args)
	case "nmap":
		opts, _ := quiet.read(name, nmapOptions, args)
		return slices.ContainsFunc(opts, func(o option) bool { return o.name == "--script" && triesScript(o.value) })
	case "ffuf":
		opts, _ := quiet.read(name, ffufOptions, args)
		return triesFFUF(opts)
	case "nuclei":
		opts, _ := quiet.read(name, nucleiOptions, args)
		return triesNuclei(opts)
	}
	if list, ok := loginLists[name]; ok {
		return list(args)
	}
	if networkTools[name] != nil {
		return false
	}
	// An unknown program may start one of the others, as sudo does.
	for i, a := range args {
		inner := path.Base(a)
		if networkTools[inner] != nil || loginLists[inner] != nil || inner == "crackmapexec" || inner == "cme" {
			return s.tries(inner, args[i+1:]) || repeaters[name] && s.logsIn(inner, args[i+1:])
		}
		if strings.ContainsAny(a, " \t\n") && len(a) < 10_000 { // bash -c "..."
			if f, err := syntax.NewParser().Parse(strings.NewReader(a), ""); err == nil && s.triesInside(f, repeaters[name]) {
				return true
			}
		}
	}
	return false
}

// logsIn reports whether a command tries any login at all.
func (s *scanner) logsIn(name string, args []string) bool {
	tool := networkTools[path.Base(name)]
	if tool == nil {
		return false
	}
	quiet := &scanner{Env: s.Env}
	tool(quiet, args)
	return quiet.Effects&GuessesPasswords != 0
}

// triesInside looks through loops and conditions. In a loop, one login becomes
// many.
func (s *scanner) triesInside(root syntax.Node, repeat bool) (many bool) {
	syntax.Walk(root, func(n syntax.Node) bool {
		if many || n == nil {
			return false
		}
		switch n := n.(type) {
		case *syntax.WhileClause, *syntax.ForClause, *syntax.FuncDecl:
			if !repeat {
				many = s.triesInside(n, true)
				return false
			}
		case *syntax.CallExpr:
			var words []string
			for _, a := range n.Args {
				w := literal(a)
				if !w.known {
					w.text = "\x00"
				}
				words = append(words, w.text)
			}
			if len(words) == 0 {
				return true
			}
			if _, local := localTools[words[0]]; !local {
				many = s.tries(words[0], words[1:]) || repeat && s.logsIn(words[0], words[1:])
			}
		}
		return !many
	})
	return many
}

// netexecList reports whether netexec gets a list. Its options take several
// values, and each may be a file.
func (s *scanner) netexecList(args []string) bool {
	for i := 0; i < len(args); i++ {
		name, first, joined := strings.Cut(args[i], "=")
		if !set("-u -p -H --username --password --hash")[name] {
			continue
		}
		var values []string
		if joined {
			values = append(values, first)
		}
		for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
			values = append(values, args[i])
		}
		if len(values) > 1 {
			return true
		}
		for _, v := range values {
			if v == "\x00" || strings.Contains(v, "/") || passwordFile.MatchString(v) || s.fileExists(v) {
				return true
			}
		}
	}
	return false
}

var passwordFile = regexp.MustCompile(`(?i)\.(txt|lst|list|dic|dict|csv)$`)

// guessedServices have an nmap script that ends in -brute.
var guessedServices = strings.Fields(`afp ajp cassandra cics citrix cvs drda ftp http http-form http-proxy
	http-wordpress http-joomla iax2 imap informix ipmi irc iscsi ldap membase metasploit mikrotik mongodb
	ms-sql mysql nessus netbus nexpose nje oracle pcanywhere pgsql pop3 redis rexec rlogin rpcap rsync
	rtsp sip smb smtp snmp socks ssh svn telnet tso vmauthd vnc vtam xmpp`)

var scriptWord = regexp.MustCompile(`[^\s,()]+`)

// triesScript reads what comes after --script: names, groups and patterns.
func triesScript(list string) bool {
	for _, w := range scriptWord.FindAllString(strings.ToLower(list), -1) {
		w = strings.TrimSuffix(path.Base(strings.TrimPrefix(w, "+")), ".nse")
		switch {
		case w == "dns-brute":
		case w == "all", w == "intrusive", w == "http-default-accounts", strings.Contains(w, "brute"), strings.Contains(w, "\x00"):
			return true
		case strings.ContainsAny(w, "*?["):
			for _, service := range guessedServices {
				if ok, err := path.Match(w, service+"-brute"); ok || err != nil {
					return true
				}
			}
		}
	}
	return false
}

// ffufKeywords are the words that ffuf replaces.
func ffufKeywords(opts []option) []string {
	keywords := []string{"FUZZ"}
	for _, o := range opts {
		if o.name != "-w" {
			continue
		}
		for list := range strings.SplitSeq(o.value, ",") {
			if i := strings.LastIndex(list, ":"); i >= 0 {
				keywords = append(keywords, list[i+1:])
			}
		}
	}
	return keywords
}

var (
	loginField = regexp.MustCompile(`(?i)pass|pwd|pw$|pin$|otp|code|secret|user|login|mail|auth`)
	fieldStart = regexp.MustCompile(`[&?;,{]`)
)

func triesFFUF(opts []option) bool {
	keywords := ffufKeywords(opts)
	// field finds the name of the field that holds a keyword.
	field := func(text string) (name string, named, found bool) {
		for _, k := range keywords {
			i := strings.Index(text, k)
			if k == "" || i < 0 {
				continue
			}
			before := text[:i]
			if all := fieldStart.FindAllStringIndex(before, -1); all != nil {
				before = before[all[len(all)-1][1]:]
			}
			name, _, named = strings.Cut(strings.Replace(before, ":", "=", 1), "=")
			name = strings.Trim(name, "\"' \t")
			if found = true; !named || loginField.MatchString(name) {
				break
			}
		}
		return name, named, found
	}
	for _, o := range opts {
		switch o.name {
		case "-d":
			name, named, found := field(o.value)
			if found && (!named || loginField.MatchString(name) || strings.HasPrefix(strings.TrimSpace(o.value), "<")) {
				return true
			}
		case "-u":
			if _, query, ok := strings.Cut(o.value, "?"); ok {
				if name, named, found := field(query); found && named && loginField.MatchString(name) {
					return true
				}
			}
		case "-H":
			name, value, _ := strings.Cut(o.value, ":")
			if strings.Contains(strings.ToLower(name), "authorization") && slices.ContainsFunc(keywords, func(k string) bool { return strings.Contains(value, k) }) {
				return true
			}
		}
	}
	return false
}

// triesNuclei: unless told otherwise, nuclei also tries default logins.
func triesNuclei(opts []option) bool {
	all := true
	for _, o := range opts {
		tags := strings.ToLower(o.value)
		login := strings.Contains(tags, "default-login") || strings.Contains(tags, "brute")
		switch o.name {
		case "-tags":
			if login {
				return true
			}
			all = false
		case "-etags", "-exclude-tags":
			if strings.Contains(tags, "default-login") {
				all = false
			}
		}
	}
	return all
}
