// Package cmdscan works out what a shell command may reach, before it runs.
//
// It lists what it understands and calls everything else unclear. It never
// looks for dangerous options, because such a list is never complete. The one
// thing it searches for everywhere is an excluded address or name: a command
// that shows one is refused, however unclear the rest is.
package cmdscan

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/scope"
	"mvdan.cc/sh/v3/syntax"
)

const (
	maxCommand = 64 << 10
	maxFile    = 1 << 20
	maxTargets = 4096
	maxReasons = 20
)

// Env is what the scanner needs to know about the world.
type Env struct {
	Scope scope.Context
	// ReadFile reads a target file on the tools host. The scan checks what it
	// returns, so the run must use exactly those bytes: see Result.Files.
	ReadFile func(name string) ([]byte, error)
	// Gateway is true when the network gateway will enforce the scope. It
	// stops redirects that leave scope, which the scanner cannot see.
	Gateway bool
}

// Effect says what a command does, apart from where it goes.
type Effect uint8

// The effects. In Autonomous mode the brief has to allow the first two.
const (
	GuessesPasswords Effect = 1 << iota
	Exploits
	// ChangesThings marks a web address with a word such as delete or logout.
	ChangesThings
	// ManyPasswords marks a command that may try more than one login, or one
	// login on many machines, which can lock accounts. It always comes with GuessesPasswords.
	ManyPasswords
)

// Reached is one target and the decision about it.
type Reached struct {
	scope.Target
	scope.Decision
}

// File is a target file as it was when it was checked.
type File struct {
	Name    string
	Content []byte
}

// Result is what the scanner found. A command with no targets reaches nothing.
type Result struct {
	Verdict     scope.Verdict
	Reasons     []string
	Warnings    []string
	Targets     []Reached
	NotTested   []netip.Addr
	Effects     Effect
	Files       []File
	Credentials []string // names of the credential placeholders used
	Passwords   []string // passwords, keys and cookies written out in the command
	Programs    []string // what the command starts, apart from harmless local tools
	LeftOut     []string // words that name addresses a tool stays away from
}

type scanner struct {
	Env
	Result
	commands int             // how many programs the line starts
	leftOut  map[string]bool // words that name addresses to avoid
}

// raise makes the verdict worse if v is worse. The reason for the worst verdict
// comes first.
func (s *scanner) raise(v scope.Verdict, format string, args ...any) {
	r := fmt.Sprintf(format, args...)
	switch {
	case slices.Contains(s.Reasons, r):
	case v > s.Verdict:
		s.Reasons = slices.Insert(s.Reasons, 0, r)
	case len(s.Reasons) < maxReasons:
		s.Reasons = append(s.Reasons, r)
	}
	s.Verdict = max(s.Verdict, v)
}

func (s *scanner) unclear(format string, args ...any) { s.raise(scope.Unclear, format, args...) }

func (s *scanner) reach(t scope.Target) {
	if len(s.Targets) >= maxTargets {
		// The sweep still finds an exclusion among the rest.
		s.unclear("there are more than %d targets", maxTargets)
		return
	}
	d := s.Scope.Check(t)
	s.Targets = append(s.Targets, Reached{t, d})
	for _, w := range d.Warnings {
		if !slices.Contains(s.Warnings, w) {
			s.Warnings = append(s.Warnings, w)
		}
	}
	for _, a := range d.NotTested {
		if !slices.Contains(s.NotTested, a) {
			s.NotTested = append(s.NotTested, a)
		}
	}
	if d.Verdict != scope.InScope {
		s.raise(d.Verdict, "%s", d.Reason)
	}
}

// Scan reads a bash command and decides whether it may run.
func Scan(command string, env Env) Result {
	s := &scanner{Env: env, leftOut: map[string]bool{}}
	if len(command) > maxCommand {
		s.unclear("the command is too long to check")
		s.sweep(command)
		return s.Result
	}
	if strings.ContainsRune(command, 0) {
		s.unclear("the command holds a hidden character")
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		s.unclear("bash could not read this command: %v", err)
		s.sweep(command)
		return s.Result
	}
	var words []string
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CallExpr:
			s.commands++
		case *syntax.Word:
			// Read before the scan, which may split braces.
			if w := literal(n); w.known {
				words = append(words, w.text)
			}
		}
		return true
	})
	if s.commands == 0 {
		s.unclear("there is no command here")
	}
	for _, st := range file.Stmts {
		s.stmt(st, false)
	}
	if s.commands > 1 {
		// Tools read hidden files such as .curlrc as settings, and another
		// command on the line could have written them.
		for _, w := range words {
			if hiddenFile.MatchString(w) {
				s.unclear("%s may be a settings file that changes what the next command does", w)
			}
		}
	}
	slices.Sort(words)
	for _, w := range slices.Compact(words) {
		if !s.leftOut[w] {
			s.sweep(w)
		}
	}
	if s.Verdict == scope.Unclear {
		s.sweep(command)
	}
	s.LeftOut = slices.Sorted(maps.Keys(s.leftOut))
	return s.Result
}

func (s *scanner) stmt(st *syntax.Stmt, piped bool) {
	if st.Coprocess || st.Disown {
		s.unclear("Rogue does not read this kind of background command")
	}
	input := piped
	for _, r := range st.Redirs {
		input = s.redirect(r) || input
	}
	switch c := st.Cmd.(type) {
	case nil:
	case *syntax.CallExpr:
		s.call(c, input)
	case *syntax.BinaryCmd:
		pipe := c.Op == syntax.Pipe || c.Op == syntax.PipeAll
		s.stmt(c.X, input)
		s.stmt(c.Y, input || pipe)
	case *syntax.Block:
		for _, inner := range c.Stmts {
			s.stmt(inner, input)
		}
	case *syntax.Subshell:
		for _, inner := range c.Stmts {
			s.stmt(inner, input)
		}
	default:
		s.unclear("Rogue cannot follow loops, conditions or functions")
		if c != nil && s.triesInside(c, false) {
			s.Effects |= GuessesPasswords | ManyPasswords
		}
	}
}

var hiddenFile = regexp.MustCompile(`(^|[^A-Za-z0-9.]|^-[A-Za-z]+)\.[A-Za-z_#]`)

var bashNet = regexp.MustCompile(`^/dev/(tcp|udp)/([^/]+)/([^/]+)$`)

// redirect checks a redirection, and reports whether it feeds a program input.
func (s *scanner) redirect(r *syntax.Redirect) (input bool) {
	if r.N != nil && strings.Trim(r.N.Value, "0123456789") != "" {
		s.unclear("Rogue cannot follow this redirection")
	}
	w := s.word(r.Word)
	if !w.known {
		return true
	}
	if strings.HasPrefix(w.text, "/dev/tcp") || strings.HasPrefix(w.text, "/dev/udp") {
		m := bashNet.FindStringSubmatch(w.text)
		if m == nil {
			s.unclear("%s is not a full network path", w.text)
			return false
		}
		if t, ok := s.host(m[2]); ok {
			s.reach(t)
		}
		return false
	}
	switch r.Op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
		if base := w.text[strings.LastIndex(w.text, "/")+1:]; strings.HasPrefix(base, ".") {
			s.unclear("%s may be a settings file that changes what a tool does", w.text)
		}
		return false
	case syntax.DplOut:
		if strings.Trim(w.text, "0123456789-") != "" {
			s.unclear("Rogue cannot follow this redirection")
		}
		return false
	}
	return true
}

type word struct {
	text  string
	known bool   // the shell will pass exactly this text
	why   string // the reason when it is not known
	glob  bool   // the shell may replace the text with file names
}

func (s *scanner) word(w *syntax.Word) word {
	out := literal(w)
	if !out.known {
		s.unclear("%s", out.why)
	} else if out.glob {
		s.unclear("the shell may replace %s with file names. Put it in quotes", out.text)
	}
	return out
}

// literal works out the text of a word, if the shell will not change it.
func literal(w *syntax.Word) word {
	unknown := func(why string) word { return word{why: why} }
	var b strings.Builder
	glob, open, list := false, false, false
	for i, p := range w.Parts {
		switch p := p.(type) {
		case *syntax.Lit:
			if i == 0 && strings.HasPrefix(p.Value, "~") {
				return unknown("~ depends on the user running the command")
			}
			for j := 0; j < len(p.Value); j++ {
				c := p.Value[j]
				if c == '\\' {
					if j++; j < len(p.Value) && p.Value[j] != '\n' {
						b.WriteByte(p.Value[j])
					}
					continue
				}
				switch {
				case strings.IndexByte("*?[", c) >= 0:
					glob = true
				case c == '{':
					open = true
				case open && (c == ',' || strings.HasPrefix(p.Value[j:], "..")):
					list = true
				case c == '}' && list && !onlyPlaceholders(w):
					return unknown("the shell expands { } into several words")
				}
				b.WriteByte(c)
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				return unknown("$'...' can hide characters")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return unknown("$\"...\" can be translated into other text")
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					return unknown("the command uses a variable or the output of another command")
				}
				b.WriteString(unescapeQuoted(lit.Value))
			}
		case *syntax.ExtGlob:
			return unknown("the shell may replace a pattern with file names")
		case *syntax.ProcSubst:
			return unknown("the command uses the output of another command")
		default:
			return unknown("the command uses a variable or the output of another command")
		}
	}
	return word{text: b.String(), known: true, glob: glob}
}

// onlyPlaceholders reports whether every brace belongs to a credential
// placeholder, which bash leaves alone.
func onlyPlaceholders(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if l, ok := p.(*syntax.Lit); ok && strings.ContainsAny(placeholder.ReplaceAllString(l.Value, ""), "{}") {
			return false
		}
	}
	return true
}

func unescapeQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
			if i++; s[i] != '\n' {
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var placeholder = regexp.MustCompile(`\{\{cred:([a-z0-9][a-z0-9_-]*)\}\}`)

func (s *scanner) call(c *syntax.CallExpr, input bool) {
	if len(c.Assigns) > 0 {
		s.unclear("setting a variable can change what a tool does")
	}
	if len(c.Args) == 0 {
		return
	}
	var args []string
	known := true
	for _, a := range c.Args {
		w := s.word(a)
		if !w.known {
			// Keep the place, so that the options around it still line up.
			known, w.text = false, "\x00"
		}
		for _, m := range placeholder.FindAllStringSubmatch(w.text, -1) {
			if !slices.Contains(s.Credentials, m[1]) {
				s.Credentials = append(s.Credentials, m[1])
			}
		}
		if strings.Contains(placeholder.ReplaceAllString(w.text, ""), "{{") && strings.Contains(w.text, "cred") {
			s.unclear("a credential is written {{cred:name}}")
		}
		args = append(args, w.text)
	}
	name, args := args[0], args[1:]
	if check, ok := localTools[name]; ok {
		if check != nil && known {
			check(s, args)
		}
		return
	}
	if !slices.Contains(s.Programs, name) {
		s.Programs = append(s.Programs, name)
	}
	if s.tries(name, args) {
		s.Effects |= GuessesPasswords | ManyPasswords
	}
	check, ok := networkTools[name]
	if !ok {
		s.unclear("Rogue does not know what %q would reach", strings.ReplaceAll(name, "\x00", "?"))
		return
	}
	if input {
		s.unclear("%s could read targets from the input it is given", name)
	}
	before := len(s.Targets)
	check(s, args)
	if len(s.Targets) == before && s.Verdict < scope.Unclear {
		s.unclear("%s has no target", name)
	}
}

var (
	sweepWords = regexp.MustCompile(`[A-Za-z0-9_.:-]+`)
	sweepLists = regexp.MustCompile(`[0-9*][0-9.,*-]+`)
	sweepCIDRs = regexp.MustCompile(`(^|[^/A-Za-z0-9_.:])([0-9A-Fa-fxX.:]+/[0-9]{1,3})\b`)
	shortDots  = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)
)

// sweep refuses text that names something excluded, wherever it appears.
func (s *scanner) sweep(text string) {
	try := func(w string) {
		// 10.5 may be a time or a version. It only counts as an address when
		// Rogue cannot tell what the command does.
		if len(w) < 8 && shortDots.MatchString(w) && (s.Verdict < scope.Unclear || !strings.Contains(w, ".")) {
			return
		}
		if why, bad := s.Scope.Mentions(w); bad {
			s.raise(scope.Refused, "%s", why)
		}
	}
	for _, w := range sweepWords.FindAllString(text, -1) {
		w = strings.Trim(w, ".-")
		try(w)
		if strings.Contains(w, ":") {
			try(strings.Trim(w, ":"))
			if i := strings.LastIndex(w, ":"); i > 0 { // address:port
				try(strings.Trim(w[:i], ":"))
			}
			for part := range strings.SplitSeq(w, ":") {
				try(part)
			}
		}
		for part := range strings.SplitSeq(w, "-") {
			if strings.Contains(part, ".") {
				try(part)
			}
		}
	}
	for _, w := range sweepLists.FindAllString(text, -1) {
		try(strings.Trim(w, ",-"))
	}
	for _, m := range sweepCIDRs.FindAllStringSubmatch(text, -1) {
		try(m[2])
	}
}
