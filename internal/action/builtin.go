package action

import (
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/scope"
)

// Limits on speed, in packets or requests a second. See
// docs/10-action-catalogue.md.
const (
	hostRate = 50
	maxRate  = 300
)

const (
	maxServiceScan = 256
	maxFindHosts   = 4096
	maxWordList    = 1 << 20 // bytes
)

//go:embed common.txt
var commonWords []byte

// commonList is the word list Rogue brings with it.
const commonList = "common"

const wordFile = "words.txt"

// Setup is what building a command needs to know.
type Setup struct {
	Scope      scope.Context
	OS         string // of the tools host: "linux" or "darwin"
	RawSockets bool   // the tool may send its own packets
	Templates  string // folder of accepted nuclei templates, if there is one
	ReadFile   func(name string) ([]byte, error)
}

// Field is one question about a built-in action. The first is always the target.
type Field struct {
	Name, Label, Default string
	Most                 int      // for a number: the highest value
	Choices              []string // if only these are allowed
}

// Plan is a built-in action that is ready for the scope check.
type Plan struct {
	Kind      Kind
	Fields    map[string]string
	Limits    map[string]int // the number fields, for an "always allow"
	Argv      []string
	Targets   []scope.Target
	Effects   cmdscan.Effect
	Files     []cmdscan.File // to put in the folder the tool runs in
	TimeLimit time.Duration
	Estimate  time.Duration // 0 if Rogue cannot tell
	Rate      int           // the most it sends each second
	Notes     []string
}

// Command is the exact command, as it is shown and logged.
func (p Plan) Command() string { return quote(p.Argv) }

func quote(argv []string) string {
	words := make([]string, len(argv))
	for i, a := range argv {
		q, err := syntax.Quote(a, syntax.LangBash)
		if err != nil { // only a null byte, which no field allows
			q = strconv.QuoteToASCII(a)
		}
		words[i] = q
	}
	return strings.Join(words, " ")
}

type builtin struct {
	title, tool string
	limit       time.Duration
	fields      []Field
	build       func(*Plan, Setup) error
}

var (
	portsField = func(n string) Field { return Field{Name: "ports", Label: "How many ports?", Default: n, Most: 65535} }
	speedField = Field{Name: "speed", Label: "Most requests a second", Default: strconv.Itoa(hostRate), Most: hostRate}
	whereField = func(label string) Field { return Field{Name: "target", Label: label} }
	leaveField = Field{Name: "without", Label: "Leave out", Default: nothing}
	urlField   = Field{Name: "url", Label: "Web address"}
)

var builtins map[Kind]builtin

func init() {
	builtins = map[Kind]builtin{
		FindHosts:   {"Find live hosts", "nmap", 10 * time.Minute, []Field{whereField("Address or range"), leaveField}, findHosts},
		DNSLookup:   {"DNS lookup", "dig", time.Minute, []Field{{Name: "name", Label: "Name"}, {Name: "type", Label: "Record type", Default: "A", Choices: []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "CAA"}}}, dnsLookup},
		ServiceScan: {"Service scan", "nmap", 30 * time.Minute, []Field{whereField("Address or range"), portsField("1000"), leaveField}, serviceScan},
		FullPortScan: {"Full port scan", "nmap", 4 * time.Hour, []Field{whereField("Address")}, func(p *Plan, s Setup) error {
			return portScan(p, s, 1, 65535, "-p", "1-65535")
		}},
		UDPScan:          {"UDP scan", "nmap", time.Hour, []Field{whereField("Address"), portsField("100")}, udpScan},
		WebFingerprint:   {"Web fingerprint", "whatweb", 5 * time.Minute, []Field{urlField}, webFingerprint},
		PageCheck:        {"Page check", "curl", time.Minute, []Field{urlField}, pageCheck},
		ContentDiscovery: {"Content discovery", "ffuf", time.Hour, []Field{urlField, {Name: "words", Label: "Word list", Default: commonList}, speedField}, contentDiscovery},
		KnownIssues:      {"Known issues check", "nuclei", 2 * time.Hour, []Field{urlField, {Name: "severity", Label: "Lowest severity", Default: "low", Choices: severities}, speedField}, knownIssues},
	}
}

var severities = []string{"info", "low", "medium", "high", "critical"}

// Title is the name people see.
func (k Kind) Title() string {
	switch k {
	case ReadCase:
		return "Read the case"
	case Command:
		return "Command"
	}
	return builtins[k].title
}

// Tool is the program a built-in action needs.
func (k Kind) Tool() string { return builtins[k].tool }

// Fields lists the questions for a built-in action.
func Fields(k Kind) []Field { return builtins[k].fields }

// Unavailable says why an action cannot run on this host, or "" if it can.
func (k Kind) Unavailable(s Setup, installed func(tool string) bool) string {
	switch {
	case !k.BuiltIn():
		return ""
	case k == UDPScan && !s.RawSockets && s.OS == "darwin":
		return "nmap needs root for a UDP scan on a Mac, and Rogue never runs tools as root. Use a Linux tools host"
	case k == UDPScan && !s.RawSockets:
		return "nmap may not send its own packets here, and a UDP scan needs that"
	case !installed(k.Tool()):
		return fmt.Sprintf("%s is not installed on the tools host", k.Tool())
	case k == KnownIssues && s.Templates == "":
		return "there are no accepted nuclei templates yet"
	}
	return ""
}

// Build checks every field and makes the command. It does not decide whether the
// targets are in scope.
func Build(k Kind, fields map[string]string, s Setup) (Plan, error) {
	b, ok := builtins[k]
	if !ok {
		return Plan{}, fmt.Errorf("%q is not a built-in action", k)
	}
	p := Plan{Kind: k, Fields: map[string]string{}, Limits: map[string]int{}, TimeLimit: b.limit, Rate: hostRate}
	for _, f := range b.fields {
		v := strings.TrimSpace(fields[f.Name])
		if v == "" {
			v = f.Default
		}
		if v == "" {
			return Plan{}, fmt.Errorf("%s is missing", strings.ToLower(f.Label))
		}
		if f.Most > 0 {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > f.Most {
				return Plan{}, fmt.Errorf("%s must be a number from 1 to %d", f.Name, f.Most)
			}
			p.Limits[f.Name], v = n, strconv.Itoa(n)
		}
		if f.Choices != nil && !slices.Contains(f.Choices, v) {
			return Plan{}, fmt.Errorf("%s must be one of %s", f.Name, strings.Join(f.Choices, ", "))
		}
		p.Fields[f.Name] = v
	}
	for name := range maps.Keys(fields) {
		if _, ok := p.Fields[name]; !ok {
			return Plan{}, fmt.Errorf("%s has no field called %q", b.title, name)
		}
	}
	if err := b.build(&p, s); err != nil {
		return Plan{}, err
	}
	if p.Estimate > p.TimeLimit {
		return Plan{}, fmt.Errorf("this would take about %s, longer than the limit of %s. Choose a smaller range or fewer ports",
			p.Estimate.Round(time.Minute), p.TimeLimit)
	}
	return p, nil
}

// hosts reads the target of a scan and returns the words nmap gets.
func hosts(p *Plan, s Setup, most uint64) (words []string, count uint64, err error) {
	text := p.Fields["target"]
	tooMany := fmt.Errorf("this action takes at most %d addresses", most)
	if most == 1 {
		tooMany = errors.New("this action takes one address")
	}
	if a, err := scope.ParseAddr(text); err == nil {
		p.Fields["target"] = a.String()
		p.Targets = []scope.Target{{Addrs: scope.Single(a)}}
		return []string{a.String()}, 1, nil
	} else if errors.Is(err, scope.ErrAmbiguous) {
		return nil, 0, err
	}
	var set scope.Addrs
	if prefix, err := netip.ParsePrefix(text); err == nil {
		if set, err = scope.ParseCIDR(text); err != nil {
			return nil, 0, err
		}
		text = prefix.Masked().String()
	} else if pattern, err := scope.ParsePattern(text); err == nil {
		set = pattern
	}
	if set != nil {
		if count = scope.Size(set); count > most {
			return nil, 0, tooMany
		}
		p.Fields["target"] = text
		p.Targets = []scope.Target{{Addrs: set}}
		return []string{text}, count, nil
	}
	name, err := scope.ParseHost(text)
	if err != nil {
		return nil, 0, fmt.Errorf("%q is not an address or a range", text)
	}
	// Scan the addresses that were checked, not whatever the name says later.
	for _, a := range s.Scope.Lookups[name].Addrs {
		words = append(words, a.Unmap().String())
	}
	if len(words) == 0 {
		return nil, 0, fmt.Errorf("%s has no known address", name)
	}
	p.Fields["target"] = name
	p.Targets = []scope.Target{{Host: name}}
	return words, uint64(len(words)), nil
}

// nothing is what a scan leaves out unless the operator says so.
const nothing = "nothing"

// leaveOut makes nmap skip addresses. It takes only spellings that nmap reads
// the way Rogue does, because nmap ignores the rest.
func leaveOut(p *Plan) (args []string, err error) {
	text := p.Fields["without"]
	if text == "" || text == nothing {
		return nil, nil
	}
	var words []string
	for item := range strings.SplitSeq(text, ",") {
		item = strings.TrimSpace(item)
		r := scope.Range{}
		if a, err := netip.ParseAddr(item); err == nil && !a.Is4In6() && a.Zone() == "" {
			r = scope.Single(a)
		} else if n, err := netip.ParsePrefix(item); err == nil && !n.Addr().Is4In6() && n == n.Masked() {
			if r, err = scope.ParseCIDR(item); err != nil {
				return nil, err
			}
		} else {
			return nil, fmt.Errorf("%q cannot be left out. Write addresses or ranges such as 10.0.0.8/29, with commas between them", item)
		}
		p.Targets[0].Except = append(p.Targets[0].Except, r)
		words = append(words, item)
	}
	if at := p.Targets[0].Addrs; at != nil && at.Within(p.Targets[0].Except) {
		return nil, errors.New("this leaves out everything")
	}
	p.Fields["without"] = strings.Join(words, ",")
	return []string{"--exclude", p.Fields["without"]}, nil
}

func nmap(p *Plan, s Setup, most uint64, perHost int, args ...string) error {
	words, count, err := hosts(p, s, most)
	if err != nil {
		return err
	}
	without, err := leaveOut(p)
	if err != nil {
		return err
	}
	var six []string
	for _, w := range words {
		if strings.Contains(w, ":") {
			six = append(six, w)
		}
	}
	argv := []string{"nmap", "-n"} // -n: Rogue does its own name lookups
	if len(six) > 0 {
		if len(six) < len(words) {
			p.Notes = append(p.Notes, "nmap scans IPv4 and IPv6 separately. This scan covers only the IPv4 addresses")
			words = slices.DeleteFunc(words, func(w string) bool { return strings.Contains(w, ":") })
		} else {
			argv = append(argv, "-6")
		}
	}
	if s.RawSockets {
		argv = append(argv, "--privileged")
	} else {
		argv = append(argv, "--unprivileged")
	}
	if count == 1 && p.Kind != FindHosts {
		argv = append(argv, "-Pn") // one address was asked for, so do not skip it
	}
	p.Rate = int(min(count*hostRate, maxRate))
	argv = append(argv, "--max-rate", strconv.Itoa(p.Rate))
	p.Argv = slices.Concat(argv, args, without, []string{"-oX", "-"}, words)
	// Counted twice, because nmap asks again when nothing answers.
	p.Estimate = time.Duration(float64(count) * float64(perHost) * 2 / float64(p.Rate) * float64(time.Second))
	return nil
}

func findHosts(p *Plan, s Setup) error { return nmap(p, s, maxFindHosts, 4, "-sn") }

func portScan(p *Plan, s Setup, most uint64, ports int, args ...string) error {
	kind := "-sT"
	if s.RawSockets {
		kind = "-sS"
	}
	return nmap(p, s, most, ports, append([]string{kind}, args...)...)
}

func serviceScan(p *Plan, s Setup) error {
	return portScan(p, s, maxServiceScan, p.Limits["ports"], "-sV", "--top-ports", p.Fields["ports"])
}

func udpScan(p *Plan, s Setup) error {
	return nmap(p, s, 1, p.Limits["ports"], "-sU", "--top-ports", p.Fields["ports"])
}

func dnsLookup(p *Plan, _ Setup) error {
	name, err := scope.ParseHost(p.Fields["name"])
	if err != nil {
		return err
	}
	if _, err := scope.ParseAddr(name); err == nil {
		return errors.New("type a name, not an address")
	}
	p.Fields["name"] = name
	p.Targets = []scope.Target{{Host: name, NameOnly: true}}
	p.Argv = []string{"dig", "+noall", "+comments", "+answer", "+time=5", "+tries=2", name, p.Fields["type"]}
	p.Estimate = time.Second
	return nil
}

// site reads the web address of an action that only sends web requests.
func site(p *Plan) (scope.Target, error) {
	t, effects, err := cmdscan.WebAddress(p.Fields["url"])
	if err != nil {
		return scope.Target{}, err
	}
	if !strings.Contains(p.Fields["url"], "://") {
		p.Fields["url"] = "http://" + p.Fields["url"]
	}
	p.Effects |= effects
	return t, nil
}

func webFingerprint(p *Plan, _ Setup) error {
	t, err := site(p)
	if err != nil {
		return err
	}
	t.AvoidsPages = true // level 1 asks for this one page
	p.Targets = []scope.Target{t}
	p.Argv = []string{"whatweb", "--aggression=1", "--follow-redirect=never", "--color=never", "--quiet", "--log-json=-", p.Fields["url"]}
	p.Estimate = 10 * time.Second
	return nil
}

func pageCheck(p *Plan, s Setup) error {
	t, err := site(p)
	if err != nil {
		return err
	}
	t.AvoidsPages = true
	p.Targets = []scope.Target{t}
	// -q: no settings file. -g: [1-5] in the address is plain text.
	p.Argv = []string{"curl", "-q", "-g", "-sS", "-i", "--max-time", "50"}
	if t.Host != "" {
		addrs := s.Scope.Lookups[t.Host].Addrs
		if len(addrs) == 0 {
			return fmt.Errorf("%s has no known address", t.Host)
		}
		a := addrs[0].Unmap().String()
		if strings.Contains(a, ":") {
			a = "[" + a + "]"
		}
		p.Argv = append(p.Argv, "--resolve", fmt.Sprintf("%s:%d:%s", t.Host, t.Ports[0], a))
	}
	p.Argv = append(p.Argv, p.Fields["url"])
	p.Estimate = 5 * time.Second
	return nil
}

func contentDiscovery(p *Plan, s Setup) error {
	t, err := site(p)
	if err != nil {
		return err
	}
	base := p.Fields["url"]
	if u, err := url.Parse(base); err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(base, "FUZZ") {
		return errors.New("type the address of a folder, without ? or #")
	}
	if !strings.HasSuffix(base, "/") || t.Path == "" {
		base = strings.TrimSuffix(base, "/") + "/"
		t.Path += "/"
	}
	p.Fields["url"] = base
	t.AvoidsPages = true
	p.Targets = []scope.Target{t}

	list := commonWords
	if name := p.Fields["words"]; name != commonList {
		if s.ReadFile == nil {
			return errors.New("word lists cannot be read here")
		}
		if list, err = s.ReadFile(name); err != nil {
			return fmt.Errorf("reading the word list: %w", err)
		}
	}
	if len(list) > maxWordList {
		return errors.New("the word list is larger than 1 MB")
	}
	words, dropped := safeWords(list, t, s.Scope)
	if len(words) == 0 {
		return errors.New("no word in the list may be tried here")
	}
	if dropped > 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("%d words were left out, because they lead to pages outside the scope", dropped))
	}
	p.Files = []cmdscan.File{{Name: wordFile, Content: []byte(strings.Join(words, "\n") + "\n")}}
	p.Rate = p.Limits["speed"]
	p.Argv = []string{"ffuf", "-u", base + "FUZZ", "-w", wordFile, "-json", "-s", "-noninteractive",
		"-t", "10", "-timeout", "10", "-rate", strconv.Itoa(p.Rate)}
	p.Estimate = time.Duration(len(words)) * time.Second / time.Duration(p.Rate)
	return nil
}

// safeWords leaves out words that lead somewhere the address itself does not,
// such as an excluded page.
func safeWords(list []byte, t scope.Target, c scope.Context) (words []string, dropped int) {
	base, folder := c.Check(t).Verdict, t.Path
	for line := range strings.Lines(string(list)) {
		w := strings.TrimSpace(line)
		if w == "" {
			continue
		}
		t.Path = folder + w
		if c.Check(t).Verdict > base {
			dropped++
			continue
		}
		words = append(words, w)
	}
	return words, dropped
}

func knownIssues(p *Plan, s Setup) error {
	t, err := site(p)
	if err != nil {
		return err
	}
	if s.Templates == "" {
		return errors.New("there are no accepted nuclei templates yet")
	}
	p.Targets = []scope.Target{t}
	p.Rate = p.Limits["speed"]
	from := slices.Index(severities, p.Fields["severity"])
	p.Argv = []string{"nuclei", "-duc", "-ni", "-dr", "-jsonl", "-silent", "-nc", "-t", s.Templates,
		"-etags", "dos,fuzz,intrusive,bruteforce,brute-force,default-login,oast,oob",
		"-severity", strings.Join(severities[from:], ","), "-rl", strconv.Itoa(p.Rate), "-u", p.Fields["url"]}
	return nil
}
