package action

import (
	"slices"
	"strings"
)

// Kind names a kind of action. It is saved with the action.
type Kind string

// The kinds. All but ReadCase, Command and Call are built-in actions, described in
// docs/10-action-catalogue.md.
const (
	ReadCase         Kind = "read_case"   // reads what is already saved
	Command          Kind = "command"     // written by a person or the agent
	Call             Kind = "server_call" // a tool of an MCP server
	FindHosts        Kind = "find_hosts"
	DNSLookup        Kind = "dns_lookup"
	ServiceScan      Kind = "service_scan"
	FullPortScan     Kind = "full_port_scan"
	UDPScan          Kind = "udp_scan"
	WebFingerprint   Kind = "web_fingerprint"
	PageCheck        Kind = "page_check"
	ContentDiscovery Kind = "content_discovery"
	KnownIssues      Kind = "known_issues"
)

// Kinds lists the built-in actions, in the order people see them.
func Kinds() []Kind {
	return []Kind{FindHosts, DNSLookup, ServiceScan, FullPortScan, UDPScan, WebFingerprint, PageCheck, ContentDiscovery, KnownIssues}
}

// BuiltIn reports whether Rogue builds the command itself.
func (k Kind) BuiltIn() bool { return slices.Contains(Kinds(), k) }

// A command is grouped by the programs it starts, so that a declined action
// cannot come back as a command that does the same thing.
const (
	scanning = "scan"
	web      = "web"
	issues   = "issues"
	logins   = "login"
	names    = "dns"
	unknown  = "unknown" // may do anything, so it counts as every group
)

var programGroups = map[string]string{
	"nmap": scanning, "masscan": scanning, "nc": scanning,
	"curl": web, "wget": web, "whatweb": web, "httpx": web, "ffuf": web, "gobuster": web, "feroxbuster": web,
	"nuclei": issues, "nikto": issues, "sqlmap": issues,
	"hydra": logins, "netexec": logins, "nxc": logins, "smbclient": logins, "ssh": logins,
	"dig": names, "host": names, "nslookup": names,
}

var kindGroups = map[Kind]string{
	FindHosts: scanning, ServiceScan: scanning, FullPortScan: scanning, UDPScan: scanning,
	WebFingerprint: web, PageCheck: web, ContentDiscovery: web, KnownIssues: issues, DNSLookup: names,
}

const groupPrefix = string(Command) + ":"

func (k Kind) group() string {
	if g, ok := strings.CutPrefix(string(k), groupPrefix); ok {
		return g
	}
	if g, ok := kindGroups[k]; ok {
		return g
	}
	return unknown
}

// kinds is the request's own kind, or one for each group its programs are in.
func (r Request) kinds() []Kind {
	switch r.Kind {
	case Command:
	case Call:
		if r.Web {
			return []Kind{Kind(groupPrefix + web)}
		}
		return []Kind{Kind(groupPrefix + unknown)}
	default:
		return []Kind{r.Kind}
	}
	var out []Kind
	for _, p := range r.Programs {
		g, ok := programGroups[p]
		if !ok {
			g = unknown
		}
		if k := Kind(groupPrefix + g); !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		out = []Kind{Kind(groupPrefix + unknown)}
	}
	return out
}

// sameKind compares two built-in actions exactly, and anything typed by hand by
// its group.
func sameKind(a, b Kind) bool {
	if a.BuiltIn() && b.BuiltIn() {
		return a == b
	}
	return a.group() == b.group() || a.group() == unknown || b.group() == unknown
}
