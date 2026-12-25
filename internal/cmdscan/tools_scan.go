package cmdscan

import (
	"regexp"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

// localTools only touch text and files on the tools host.
var localTools = map[string]func(*scanner, []string){
	"echo": nil, "printf": nil, "true": nil, "false": nil, ":": nil, "sleep": nil, "date": nil,
	"grep": nil, "egrep": nil, "fgrep": nil, "head": nil, "tail": nil, "uniq": nil, "wc": nil,
	"cut": nil, "tr": nil, "cat": nil, "jq": nil, "ls": nil,
	"sort": func(s *scanner, args []string) {
		for _, a := range args {
			if strings.HasPrefix(a, "--") { // --compress-program runs a program
				s.unclear("Rogue does not know what sort does with %s", a)
			}
		}
	},
}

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

// exclusions reads addresses the tool will leave out by itself.
func (s *scanner) exclusions(opts []option, name string, patterns bool) []scope.Range {
	var out []scope.Range
	for _, o := range opts {
		if o.name != name {
			continue
		}
		ok := true
		for item := range strings.SplitSeq(o.value, ",") {
			r, err := scope.ParseCIDR(item)
			if err == nil {
				out = append(out, r)
			} else if a, err := scope.ParseAddr(item); err == nil {
				out = append(out, scope.Single(a))
			} else if r, found := lastPartRange(item); found && patterns {
				out = append(out, r)
			} else {
				ok = false
				s.unclear("Rogue cannot tell what %s leaves out", name)
			}
		}
		if ok {
			s.leftOut[o.value], s.leftOut[name+"="+o.value] = true, true
		}
	}
	return out
}

// lastPartRange reads patterns such as 10.0.0.8-15, which are one plain range.
func lastPartRange(s string) (scope.Range, bool) {
	i := strings.LastIndex(s, ".")
	lo, hi, ok := strings.Cut(s[i+1:], "-")
	if !ok || i < 0 || strings.Count(s, ".") != 3 {
		return scope.Range{}, false
	}
	a, err1 := scope.ParseAddr(s[:i+1] + lo)
	b, err2 := scope.ParseAddr(s[:i+1] + hi)
	return scope.Range{First: a, Last: b}, err1 == nil && err2 == nil && !b.Less(a)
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
