package cmdscan

import (
	"slices"
	"strconv"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
)

var curlOptions = options{
	style: gnuGap,
	flags: `-s -S -v -i -I -k -f -g -q -4 -6 -N -O -j -G -L -# -0 -1 -a -R -J
		--silent --show-error --verbose --include --show-headers --head --insecure --fail --fail-with-body
		--globoff --disable --ipv4 --ipv6 --no-buffer --remote-name --get --location --location-trusted
		--compressed --http1.0 --http1.1 --http2 --path-as-is --no-progress-meter --progress-bar --raw
		--tlsv1 --tlsv1.0 --tlsv1.1 --tlsv1.2 --tlsv1.3 --basic --digest --ntlm --anyauth
		--create-dirs --retry-connrefused --retry-all-errors --no-keepalive`,
	values: `-o -A -e -m -w -b -c -r -H -X -d -F -T -u -D
		--output --user-agent --referer --max-time --connect-timeout --write-out --cookie --cookie-jar
		--range --header --request --data --data-raw --data-binary --data-ascii --data-urlencode --json
		--form --form-string --upload-file --user --url --retry --retry-delay --retry-max-time --resolve
		--dump-header --max-redirs --max-filesize --limit-rate --output-dir --tls-max --ciphers
		--cacert --cert --key --oauth2-bearer`,
}

func (s *scanner) curl(args []string) {
	opts, urls := s.read("curl", curlOptions, args)
	glob := true
	for _, o := range opts {
		switch o.name {
		case "--url":
			urls = append(urls, o.value)
		case "-g", "--globoff":
			glob = false
		case "-H", "--header":
			s.header(o.value)
		case "-L", "--location", "--location-trusted":
			s.follows()
		case "-X", "--request":
			s.method(o.value)
		case "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json",
			"-F", "--form", "--form-string", "-T", "--upload-file":
			s.Effects |= Exploits
		case "-u", "--user":
			s.Effects |= GuessesPasswords
		case "--resolve":
			s.curlResolve(o.value)
		}
	}
	for _, u := range urls {
		if len(s.Targets) >= maxTargets {
			s.unclear("there are more than %d targets", maxTargets)
			break
		}
		list := []string{u}
		if glob {
			var ok bool
			if list, ok = expandSite(u); !ok {
				s.unclear("Rogue cannot follow the { } or [ ] in %s", strconv.QuoteToASCII(u))
				continue
			}
		}
		for _, one := range list {
			s.reachWeb(one)
		}
	}
}

// curlResolve reads host:port:address[,address].
func (s *scanner) curlResolve(v string) {
	parts := strings.SplitN(strings.TrimPrefix(v, "+"), ":", 3)
	if len(parts) != 3 || parts[0] == "*" {
		s.unclear("Rogue cannot read --resolve %s", v)
		return
	}
	for a := range strings.SplitSeq(parts[2], ",") {
		s.reachHost(a)
	}
}

const maxSites = 1024

// expandSite applies curl's own { } and [ ] to the site part of an address.
// Those in the page part cannot change where curl connects.
func expandSite(u string) ([]string, bool) {
	start := 0
	if i := strings.Index(u, "://"); i >= 0 {
		start = i + 3
	}
	end := len(u)
	if i := strings.IndexAny(u[start:], "/?#"); i >= 0 {
		end = start + i
	}
	sites := []string{u[:start]}
	rest, page := u[start:end], u[end:]
	for rest != "" {
		i := strings.IndexAny(rest, "{}[]\\")
		if i < 0 {
			i = len(rest)
		}
		items := []string{rest[:i]}
		if rest = rest[i:]; rest != "" {
			closing := map[byte]string{'{': "}", '[': "]"}[rest[0]]
			j := strings.Index(rest, closing)
			if closing == "" || j < 0 {
				return nil, false
			}
			inner, ok := expandGroup(rest[0], rest[1:j])
			if !ok {
				return nil, false
			}
			for k := range inner {
				inner[k] = items[0] + inner[k]
			}
			items, rest = inner, rest[j+1:]
		}
		if len(sites)*len(items) > maxSites {
			return nil, false
		}
		var joined []string
		for _, a := range sites {
			for _, b := range items {
				joined = append(joined, a+b)
			}
		}
		sites = joined
	}
	for i := range sites {
		sites[i] += page
	}
	return sites, true
}

func expandGroup(kind byte, inner string) ([]string, bool) {
	if strings.ContainsAny(inner, "{}[]\\") {
		return nil, false
	}
	if kind == '{' {
		return strings.Split(inner, ","), true
	}
	if _, err := scope.ParseAddr(inner); err == nil && strings.Contains(inner, ":") {
		return []string{"[" + inner + "]"}, true
	}
	lo, hi, _ := strings.Cut(inner, "-")
	a, err1 := strconv.Atoi(lo)
	b, err2 := strconv.Atoi(hi)
	if err1 == nil && err2 == nil && strconv.Itoa(a) == lo && strconv.Itoa(b) == hi && 0 <= a && a <= b && b-a < maxSites {
		var out []string
		for n := a; n <= b; n++ {
			out = append(out, strconv.Itoa(n))
		}
		return out, true
	}
	if len(lo) == 1 && len(hi) == 1 && lo <= hi && strings.ToLower(lo+hi) == lo+hi && lo >= "a" && hi <= "z" {
		var out []string
		for c := lo[0]; c <= hi[0]; c++ {
			out = append(out, string(c))
		}
		return out, true
	}
	return nil, false
}

var wgetOptions = options{
	flags: `-q -v -nv -S -c -N -nc -nd -4 -6 --quiet --verbose --no-verbose --server-response --spider
		--continue --timestamping --no-clobber --no-check-certificate --content-on-error`,
	values: `-O -o -a -P -T -t -w -U --output-document --output-file --append-output --directory-prefix
		--timeout --tries --wait --user-agent --header --max-redirect --post-data --post-file --method
		--body-data --user --password --limit-rate`,
}

func (s *scanner) wget(args []string) {
	opts, urls := s.read("wget", wgetOptions, args)
	follows := true
	for _, o := range opts {
		switch o.name {
		case "--max-redirect":
			follows = o.value != "0"
		case "--header":
			s.header(o.value)
		case "--post-data", "--post-file", "--body-data":
			s.Effects |= Exploits
		case "--method":
			s.method(o.value)
		case "--user", "--password":
			s.Effects |= GuessesPasswords
		}
	}
	if follows {
		s.follows()
	}
	for _, u := range urls {
		s.reachWeb(u)
	}
}

var nucleiOptions = options{
	style: goFlag,
	flags: "-ni -no-interactsh -duc -disable-update-check -silent -nc -no-color -v -verbose -j -jsonl -as -stats -dr -disable-redirects",
	values: `-u -target -l -list -s -severity -es -exclude-severity -tags -etags -exclude-tags -o -output
		-rl -rate-limit -c -concurrency -bs -bulk-size -timeout -retries -H -header`,
}

func (s *scanner) nuclei(args []string) {
	opts, rest := s.read("nuclei", nucleiOptions, args)
	s.Effects |= Exploits
	outside, updates, follows := true, true, true
	for _, o := range opts {
		switch o.name {
		case "-ni", "-no-interactsh":
			outside = false
		case "-duc", "-disable-update-check":
			updates = false
		case "-dr", "-disable-redirects":
			follows = false
		case "-u", "-target":
			for u := range strings.SplitSeq(o.value, ",") {
				s.reachWeb(u)
			}
		case "-l", "-list":
			s.targetFile(o.value, s.reachWeb)
		case "-H", "-header":
			s.header(o.value)
		}
	}
	if outside {
		s.unclear("nuclei makes targets contact an outside server unless -ni is used")
	}
	if updates {
		s.unclear("nuclei may contact its makers and change its templates unless -duc is used")
	}
	if follows {
		s.follows()
	}
	s.extra("nuclei", rest)
}

// extra makes words the tool would ignore, or read in its own way, unclear.
func (s *scanner) extra(tool string, rest []string) {
	if len(rest) > 0 {
		s.unclear("Rogue does not know what %s does with %s", tool, strings.ReplaceAll(rest[0], "\x00", "?"))
	}
}

var httpxOptions = options{
	style: goFlag,
	flags: `-sc -status-code -title -td -tech-detect -cl -content-length -ct -content-type -location -server
		-web-server -ip -silent -nc -no-color -json -j -duc -disable-update-check -v -verbose`,
	values: `-u -target -l -list -o -output -t -threads -rl -rate-limit -timeout -retries -H -header
		-mc -match-code -fc -filter-code`,
}

func (s *scanner) httpx(args []string) {
	opts, rest := s.read("httpx", httpxOptions, args)
	// Without a scheme, httpx tries both ports.
	reach := func(u string) {
		s.reachWeb(u)
		if !strings.Contains(u, "://") {
			s.reachWeb("https://" + u)
		}
	}
	for _, o := range opts {
		switch o.name {
		case "-u", "-target":
			for u := range strings.SplitSeq(o.value, ",") {
				reach(u)
			}
		case "-l", "-list":
			s.targetFile(o.value, reach)
		case "-H", "-header":
			s.header(o.value)
		}
	}
	s.extra("httpx", rest)
}

var ffufOptions = options{
	style: goFlag,
	flags: `-s -c -v -ac -ach -ic -json -sa -se -sf -k -D -or -raw -http2 -ignore-body -recursion -noninteractive -r`,
	values: `-u -w -mc -ml -mr -ms -mt -mw -mmode -fc -fl -fr -fs -ft -fw -fmode -t -p -rate -e -o -of -od -H -X -b
		-d -sni -timeout -maxtime -maxtime-job -recursion-depth -recursion-strategy -mode -acc`,
}

func (s *scanner) ffuf(args []string) {
	opts, rest := s.read("ffuf", ffufOptions, args)
	keywords := []string{"FUZZ"}
	for _, o := range opts {
		if o.name == "-w" {
			for list := range strings.SplitSeq(o.value, ",") {
				if i := strings.LastIndex(list, ":"); i >= 0 {
					keywords = append(keywords, list[i+1:])
				}
			}
		}
	}
	// A word list must never choose the machine or the site.
	fixed := func(text string) bool {
		if slices.ContainsFunc(keywords, func(k string) bool { return strings.Contains(text, k) }) {
			s.unclear("the word list would choose the target")
			return false
		}
		return true
	}
	for _, o := range opts {
		switch o.name {
		case "-u":
			site := o.value
			if i := strings.Index(site, "://"); i >= 0 {
				site = site[i+3:]
			}
			if i := strings.IndexAny(site, "/?#"); i >= 0 {
				site = site[:i]
			}
			if fixed(site) {
				s.reachWeb(o.value)
			}
		case "-H":
			name, _, _ := strings.Cut(o.value, ":")
			if fixed(name) && (!strings.EqualFold(strings.TrimSpace(name), "host") || fixed(o.value)) {
				s.header(o.value)
			}
		case "-sni":
			if fixed(o.value) {
				s.siteName(o.value)
			}
		case "-r":
			s.follows()
		case "-X":
			s.method(o.value)
		case "-d":
			s.Effects |= Exploits
		}
	}
	s.extra("ffuf", rest)
}

var gobusterOptions = options{
	flags:  "-k -q -e -f -n -z --no-tls-validation --quiet --expanded --add-slash --no-status --no-progress --no-error -r --follow-redirect",
	values: "-u --url -w --wordlist -x --extensions -s --status-codes -b --status-codes-blacklist -t --threads -o --output -H --headers -a --useragent --delay --timeout --exclude-length",
}

func (s *scanner) gobuster(args []string) {
	if len(args) == 0 || args[0] != "dir" {
		s.unclear("Rogue only knows gobuster dir")
		return
	}
	opts, rest := s.read("gobuster", gobusterOptions, args[1:])
	s.webOptions(opts)
	s.extra("gobuster", rest)
}

var feroxOptions = options{
	flags: "-k --insecure -q --quiet --silent -n --no-recursion -f --add-slash --dont-extract-links -r --redirects",
	values: `-u --url -w --wordlist -x --extensions -t --threads -d --depth -o --output -H --headers -s --status-codes
		-C --filter-status --rate-limit -T --timeout -L --scan-limit --time-limit -a --user-agent`,
}

func (s *scanner) feroxbuster(args []string) {
	opts, rest := s.read("feroxbuster", feroxOptions, args)
	s.webOptions(opts)
	s.extra("feroxbuster", rest)
}

func (s *scanner) webOptions(opts []option) {
	for _, o := range opts {
		switch o.name {
		case "-u", "--url":
			s.reachWeb(o.value)
		case "-H", "--headers":
			s.header(o.value)
		case "-r", "--follow-redirect", "--redirects":
			s.follows()
		}
	}
}

var niktoOptions = options{
	style:  exact,
	flags:  "-ssl -nossl -nointeractive -nolookup",
	values: "-h -host -p -port -o -output -Format -maxtime -timeout -Pause",
}

func (s *scanner) nikto(args []string) {
	opts, rest := s.read("nikto", niktoOptions, args)
	s.Effects |= Exploits
	var ports []uint16
	for _, o := range opts {
		if o.name != "-p" && o.name != "-port" {
			continue
		}
		for p := range strings.SplitSeq(o.value, ",") {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil || n == 0 {
				s.unclear("Rogue cannot read the port list %s", o.value)
				continue
			}
			ports = append(ports, uint16(n))
		}
	}
	for _, o := range opts {
		if o.name != "-h" && o.name != "-host" {
			continue
		}
		if s.fileExists(o.value) {
			s.unclear("nikto would read targets from the file %s", o.value)
			continue
		}
		if t, ok := s.web(o.value); ok {
			t.Ports = append(t.Ports, ports...)
			s.reach(t)
		}
	}
	s.extra("nikto", rest)
}

func (s *scanner) fileExists(name string) bool {
	if s.ReadFile == nil {
		return false
	}
	_, err := s.ReadFile(name)
	return err == nil
}

var whatwebOptions = options{
	flags: "-v -q --verbose --quiet --no-errors",
	values: `-a --aggression -t --max-threads -U --user-agent -H --header --color --follow-redirect --max-redirects
		--log-brief --log-verbose --log-json --log-xml --open-timeout --read-timeout --wait`,
}

func (s *scanner) whatweb(args []string) {
	opts, targets := s.read("whatweb", whatwebOptions, args)
	follows := true
	for _, o := range opts {
		switch o.name {
		case "--follow-redirect":
			follows = o.value != "never"
		case "-H", "--header":
			s.header(o.value)
		}
	}
	if follows {
		s.follows()
	}
	for _, t := range targets {
		if set, ok := s.addrs(t, true); ok {
			s.reach(scope.Target{Addrs: set, Web: true, Ports: []uint16{80}})
		} else {
			s.reachWeb(t)
		}
	}
}

var sqlmapOptions = options{
	flags: `--batch --random-agent --flush-session --ignore-redirects --dbs --tables --columns --dump --banner
		--current-user --current-db --is-dba --users --force-ssl --fresh-queries -b -o`,
	values: `-u --url -p --data --cookie --level --risk --dbms --threads --technique -D -T -C -v -H --header
		--headers --user-agent -A --referer --timeout --retries --delay --method --host --output-dir`,
}

func (s *scanner) sqlmap(args []string) {
	opts, rest := s.read("sqlmap", sqlmapOptions, args)
	s.Effects |= Exploits
	follows := true
	for _, o := range opts {
		switch o.name {
		case "-u", "--url":
			s.reachWeb(o.value)
		case "-H", "--header":
			s.header(o.value)
		case "--headers":
			for h := range strings.SplitSeq(strings.ReplaceAll(o.value, `\n`, "\n"), "\n") {
				s.header(h)
			}
		case "--host":
			s.siteName(o.value)
		case "--ignore-redirects":
			follows = false
		}
	}
	if follows {
		s.follows()
	}
	s.extra("sqlmap", rest)
}
