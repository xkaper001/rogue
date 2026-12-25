package cmdscan

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

// localTools only touch text and files on the tools host.
var localTools = map[string]func(*scanner, []string){
	"echo": nil, "true": nil, "false": nil, ":": nil, "sleep": nil, "date": nil,
	"grep": nil, "egrep": nil, "fgrep": nil, "head": nil, "tail": nil, "uniq": nil, "wc": nil,
	"cut": nil, "tr": nil, "cat": nil, "jq": nil, "ls": nil,
	"printf": func(s *scanner, args []string) {
		if len(args) > 0 && strings.HasPrefix(args[0], "-v") {
			s.unclear("setting a variable can change what a tool does")
		}
	},
	"sort": func(s *scanner, args []string) {
		for _, a := range args {
			if strings.HasPrefix(a, "-") && !sortFlags.MatchString(a) { // --compress-program runs a program
				s.unclear("Rogue does not know what sort does with %s", a)
			}
		}
	},
}

var sortFlags = regexp.MustCompile(`^-[bdfghnrRsuVz]*$|^-[kt].*$`)

// networkTools reach something. Each parser lists the options it understands.
var networkTools map[string]func(*scanner, []string)

func init() {
	networkTools = map[string]func(*scanner, []string){
		"nmap": (*scanner).nmap, "masscan": (*scanner).masscan, "nuclei": (*scanner).nuclei,
		"httpx": (*scanner).httpx, "ffuf": (*scanner).ffuf, "gobuster": (*scanner).gobuster,
		"feroxbuster": (*scanner).feroxbuster, "curl": (*scanner).curl, "wget": (*scanner).wget,
		"nikto": (*scanner).nikto, "whatweb": (*scanner).whatweb, "sqlmap": (*scanner).sqlmap,
		"hydra": (*scanner).hydra, "netexec": (*scanner).netexec, "nxc": (*scanner).netexec,
		"smbclient": (*scanner).smbclient, "ssh": (*scanner).ssh, "nc": (*scanner).nc,
	}
}

var nmapOptions = options{
	style: exact,
	flags: `-O -A -Pn -n -R -F -r -6 -f -PE -PP -PM -PR --open --reason --packet-trace --append-output
		--no-stylesheet --webxml --system-dns --traceroute --osscan-limit --osscan-guess --fuzzy
		--version-light --version-all --version-trace --badsum --privileged --unprivileged
		--send-eth --send-ip --disable-arp-ping --noninteractive`,
	values: `-p -e -g -oN -oX -oG -oA -T -iL -iR -D --source-port --top-ports --port-ratio --exclude-ports
		--max-retries --min-rate --max-rate --host-timeout --scan-delay --max-scan-delay
		--min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --min-hostgroup --max-hostgroup
		--min-parallelism --max-parallelism --version-intensity --mtu --data-length --ttl
		--stats-every --max-os-tries --script-timeout --dns-servers --script --exclude`,
	joined: "-p -T -e -g -iL -iR -D -oN -oX -oG -oA -s -v? -d? -PS? -PA? -PU? -PY? -PO?",
}

var (
	nmapScans = regexp.MustCompile(`^[STAWMUNFXnPVCOLYZ]+$`)
	verbose   = regexp.MustCompile(`^(v*|d*|[0-9]+)$`)
	portList  = regexp.MustCompile(`^[0-9,-]*$`)
)

// nmapScripts reach only the host being scanned.
var nmapScripts = set(`default banner http-title http-headers http-server-header http-methods http-robots.txt
	http-favicon http-enum http-security-headers http-auth http-generator ssl-cert ssl-enum-ciphers ssl-date
	ssh-hostkey ssh2-enum-algos ssh-auth-methods smb-os-discovery smb-security-mode smb2-security-mode
	smb2-time smb-protocols smb-enum-shares ftp-anon ftp-syst smtp-commands mysql-info ms-sql-info
	rdp-ntlm-info rdp-enum-encryption nbstat ldap-rootdse vnc-info redis-info mongodb-info snmp-info`)

func (s *scanner) nmap(args []string) {
	opts, targets := s.read("nmap", nmapOptions, args)
	except := s.exclusions(opts, "--exclude", true)
	for _, o := range opts {
		switch o.name {
		case "-iL":
			s.targetFile(o.value, func(line string) {
				line, _, _ = strings.Cut(line, "#")
				targets = append(targets, strings.Fields(line)...)
			})
		case "-iR":
			s.raise(scope.Refused, "nmap would pick random addresses")
		case "-D":
			for d := range strings.SplitSeq(o.value, ",") {
				if d == "ME" {
					continue
				}
				if strings.HasPrefix(d, "RND") {
					s.unclear("nmap would pick random decoys, and targets would answer them")
					continue
				}
				s.reachHost(d)
			}
		case "--dns-servers":
			for d := range strings.SplitSeq(o.value, ",") {
				s.reachHost(d)
			}
		case "--script":
			s.nmapScript(o.value)
		case "-s":
			if !nmapScans.MatchString(o.value) {
				s.unclear("Rogue does not know what nmap does with -s%s", o.value)
			}
		case "-v", "-d":
			if !verbose.MatchString(o.value) {
				s.unclear("Rogue does not know what nmap does with %s%s", o.name, o.value)
			}
		case "-PS", "-PA", "-PU", "-PY", "-PO":
			if !portList.MatchString(o.value) {
				s.unclear("Rogue does not know what nmap does with %s%s", o.name, o.value)
			}
		}
	}
	for _, t := range targets {
		s.reachSet(t, true, except)
	}
	if len(targets) > maxTargets {
		s.sweep(strings.Join(targets, "\n"))
	}
}

func (s *scanner) nmapScript(list string) {
	for name := range strings.SplitSeq(list, ",") {
		if name == "brute" || strings.HasSuffix(name, "-brute") && !strings.Contains(name, "/") {
			// dns-brute asks outside servers about names it makes up.
			if name == "dns-brute" {
				s.unclear("dns-brute looks up names that may be out of scope")
			}
			s.Effects |= GuessesPasswords
			continue
		}
		if !nmapScripts[name] {
			s.Effects |= Exploits
			s.unclear("Rogue does not know what the nmap script %s does", name)
		}
	}
}

// exclusions reads addresses the tool will leave out by itself. This is the one
// place where a mistake would let an exclusion through, so it only accepts
// what the tools are known to honour.
func (s *scanner) exclusions(opts []option, name string, patterns bool) []scope.Range {
	var out []scope.Range
	seen := false
	for _, o := range opts {
		if o.name != name {
			continue
		}
		if seen {
			s.unclear("only the last %s counts. Put every address in one", name)
			return nil
		}
		seen = true
		for item := range strings.SplitSeq(o.value, ",") {
			r, ok := plainRange(item, patterns)
			if !ok {
				s.unclear("Rogue cannot tell what %s %s leaves out", name, item)
				return nil
			}
			out = append(out, r)
		}
		s.leftOut[o.value], s.leftOut[name+"="+o.value] = true, true
	}
	return out
}

// plainRange reads an address, a CIDR range, or a pattern such as 10.0.0.8-15,
// in the usual spelling only. Nmap ignores others, such as 10.10.
func plainRange(s string, patterns bool) (scope.Range, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && !p.Addr().Is4In6() {
		r, err := scope.ParseCIDR(s)
		return r, err == nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return scope.Single(a), !a.Is4In6() && a.Zone() == ""
	}
	i := strings.LastIndex(s, ".")
	lo, hi, ok := strings.Cut(s[i+1:], "-")
	if !ok || !patterns {
		return scope.Range{}, false
	}
	a, err1 := netip.ParseAddr(s[:i+1] + lo)
	b, err2 := netip.ParseAddr(s[:i+1] + hi)
	return scope.Range{First: a, Last: b}, err1 == nil && err2 == nil && a.Is4() && b.Is4() && !b.Less(a)
}

var masscanOptions = options{
	style: exact,
	flags: "--banners --open --open-only -Pn -n -sS -v",
	values: `-p --ports --rate --max-rate --range --exclude --wait --retries --seed --shard
		-oX -oJ -oL -oG -oB -e --interface --adapter --source-port`,
	joined: "-p",
}

func (s *scanner) masscan(args []string) {
	opts, targets := s.read("masscan", masscanOptions, args)
	except := s.exclusions(opts, "--exclude", false)
	for _, o := range opts {
		if o.name == "--range" {
			targets = append(targets, o.value)
		}
	}
	for _, t := range targets {
		for item := range strings.SplitSeq(t, ",") {
			if lo, hi, ok := strings.Cut(item, "-"); ok {
				a, err1 := scope.ParseAddr(lo)
				b, err2 := scope.ParseAddr(hi)
				if err1 != nil || err2 != nil || a.BitLen() != b.BitLen() || b.Less(a) || strings.Count(hi, ".") != 3 {
					s.unclear("Rogue cannot read the range %s", item)
					continue
				}
				s.reach(scope.Target{Addrs: scope.Range{First: a, Last: b}, Except: except})
				continue
			}
			s.reachSet(item, false, except)
		}
	}
}
