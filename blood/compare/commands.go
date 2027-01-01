package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/cmdscan"
	"github.com/xkaper001/rogue/internal/redact"
)

func init() {
	tasks = append(tasks,
		task{name: "command", inputs: commandInputs, answers: func(in []string) []string { return []string{scan(in[0])} }, known: saferCommand},
		task{name: "fill", inputs: func(m *maker) [][]string {
			return each(allValid(m.more(append(fromTests("redact"), fills...), 20000, append(commandBits, "{{cred:admin}}", "{{cred:tok}}", "{{cred:x}}")...)))
		}, answers: func(in []string) []string {
			script, env, err := redact.Fill(in[0], map[string]string{"admin": "a'b", "tok": "abc123xyz"})
			if err != nil {
				return []string{"refused"}
			}
			out := []any{script}
			for i := range len(env) {
				out = append(out, env[fmt.Sprintf("ROGUE_CRED_%d", i+1)])
			}
			return []string{row(out...)}
		}, known: func(in []string, want, got string) string {
			if want == "refused" && !strings.HasPrefix(scan(in[0]), "in scope") {
				return "only Blood can read it, and it is not in scope"
			}
			if got == "refused" {
				return "Blood fills in nothing where it cannot read the whole command"
			}
			return ""
		}})
}

var fills = []string{
	`curl -u admin:{{cred:admin}} http://10.0.0.5/`, `curl -H "Cookie: {{cred:tok}}" 'http://10.0.0.5/{{cred:tok}}'`, `a=$(echo {{cred:tok}}) cat <<E` + "\n{{cred:admin}}\nE\n",
	`echo "$(echo '{{cred:admin}}' {{cred:tok}})"`, `cat <<< "{{cred:tok}}" > {{cred:tok}}`, `echo ${x:-{{cred:tok}}}`, `cat <<'E'` + "\n{{cred:admin}}\nE\n",
}

var commandBits = []string{
	"'", `"`, `\`, "$", "{", "}", "(", ")", "[", "]", ",", "-", ".", "/", ":", "@", "%", "*", "?", " ", "\t", "\n", ";", "&", "&&", "||", "|", "<", ">", ">&", ">>", "<<<",
	"<<E\n", "\nE\n", "`", "#", "~", "!", "=", "é", "$(", "${", "$((", "))", "$'", `$"`, "if ", "then ", "fi", "for x in ", "do ", "done", "while ", "case ", "esac", "in ", "[[ ", " ]]", "((", "{ ", "; }",
	"10.0.0.10", "10.0.0.5", "192.0.2.1", "hr.acme.test", "app.acme.test", "http://", "https://", "-u", "--", " -iL good.txt", " -L ", " -H ", " -p ", " -o ", "0x", "1-20", "{1..3}", "{a,b}", "$X", "${X}", "$IFS",
	"/dev/tcp/10.0.0.10/80", "time ", "function f ", "f() ", "eval ", "bash -c ", "xargs ", "sudo ", "2>&1", "x=1 ", "a=(1 2)", "@(a|b)", "<(", "$[1]", "\\\n",
}

func commandInputs(m *maker) [][]string {
	var seeds []string
	for _, s := range fromTests("cmdscan") {
		if strings.Contains(s, "%") { // the places of the fuzz test
			for _, x := range []string{"10.0.0.10", "10.0.0.6", "10.10", "::ffff:10.0.0.10", "2001:db8::bad", "HR.Acme.Test.", "192.0.2.1"} {
				seeds = append(seeds, strings.ReplaceAll(s, "%", x))
			}
		}
		if len(s) > 3 {
			seeds = append(seeds, s)
		}
	}
	n := 60000
	if os.Getenv("MORE") != "" {
		n = 1000000
	}
	return each(allValid(m.more(seeds, n, commandBits...)))
}

var commandFiles = map[string]string{
	"good.txt": "10.0.0.5\n10.0.0.6 10.0.0.7 # web servers\n",
	"bad.txt":  "10.0.0.5\n10.0.0.10\n",
	"out.txt":  "10.0.0.5\n192.0.2.1\n",
	"urls.txt": "http://10.0.0.5/\n10.0.0.6:8080\n",
}

const commandScope = "10.0.0.0/24\n!10.0.0.10\n2001:db8::/64\n!2001:db8::bad\napp.acme.test = 203.0.113.5\n!hr.acme.test\n*.lab.test"
const commandLookups = "app.acme.test=203.0.113.5\nhr.acme.test=203.0.113.6"

func scan(command string) (answer string) {
	defer func() {
		if recover() != nil {
			answer = crashed
		}
	}()

	r := cmdscan.Scan(command, cmdscan.Env{Scope: world(commandScope, commandLookups, ""), ReadFile: func(name string) ([]byte, error) {
		if s, ok := commandFiles[name]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}})
	var targets, files []string
	for _, t := range r.Targets {
		targets = append(targets, fmt.Sprintf("%s=%s", t.Target, t.Verdict))
	}
	for _, f := range r.Files {
		files = append(files, f.Name)
	}
	slices.Sort(targets)
	effects := ""
	for i, c := range "gecm" {
		if r.Effects&(1<<i) != 0 {
			effects += string(c)
		}
	}
	return row(r.Verdict, effects, strings.Join(slices.Compact(targets), " "), strings.Join(files, ","), strings.Join(r.Credentials, ","), strings.Join(r.Passwords, ","),
		strings.Join(r.Programs, ","), strings.Join(r.LeftOut, ","), len(r.NotTested), strings.Join(r.Warnings, "|"), strings.Join(r.Reasons, "|"))
}

// saferCommand allows Blood to be stricter, when it finds every target that Go
// finds and every effect.
func saferCommand(in []string, want, got string) string {
	if want == crashed {
		return "the Go app crashes"
	}
	w, g := strings.Split(want, "\t"), strings.Split(got, "\t")
	if len(w) != len(g) {
		return ""
	}
	goRead, bloodRead := !strings.Contains(w[10], notRead), !strings.Contains(g[10], notRead)
	strict := g[0] == "unclear" || g[0] == "refused"
	switch {
	case !goRead && !bloodRead && slices.Equal(w[:10], g[:10]):
		return "both cannot read it, and give another reason"
	case !goRead && bloodRead && strict:
		return "only Blood can read it, and it is not in scope"
	case w[0] != "in scope" && !bloodRead:
		return "only Go can read it, and it is not in scope"
	case strict && g[0] == w[0] && hasAll(g[2], w[2]) && hasLetters(g[1], w[1]):
		return "both stop it for other reasons, and Blood finds no fewer targets"
	}
	return ""
}

func hasAll(got, want string) bool {
	have := strings.Split(got, " ")
	return !slices.ContainsFunc(strings.Split(want, " "), func(t string) bool { return t != "" && !slices.Contains(have, t) })
}

func hasLetters(got, want string) bool {
	return !strings.ContainsFunc(want, func(r rune) bool { return !strings.ContainsRune(got, r) })
}

const crashed = "the Go app crashed"
const notRead = "bash could not read this command"
