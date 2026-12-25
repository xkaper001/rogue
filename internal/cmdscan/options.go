package cmdscan

import (
	"strings"
)

// style says how a tool reads its options.
type style int

const (
	gnu    style = iota // -abc is three options, --name=value
	gnuGap              // as gnu, but --name=value is not accepted (curl)
	goFlag              // -name and --name are the same, and options stop at the first other word
	exact               // each option is one whole word (nmap, masscan, nikto, netexec)
)

// options lists what Rogue understands about a tool. Anything else is unclear.
type options struct {
	style  style
	flags  string // options without a value
	values string // options with a value
	// joined holds options that may have their value attached, such as -p80,
	// for the exact style. A trailing "?" means it may also have no value, and
	// then the next word is never its value.
	joined string
}

type option struct{ name, value string }

// read splits a tool's words into options and the rest.
func (s *scanner) read(tool string, o options, args []string) (opts []option, rest []string) {
	defer func() { s.passwords(tool, opts) }()
	flags, values := set(o.flags), set(o.values)
	bad := func(a string) {
		s.unclear("Rogue does not know what %s does with %s", tool, strings.ReplaceAll(a, "\x00", "?"))
	}
	next := func(i *int, name string) string {
		if *i++; *i >= len(args) {
			s.unclear("%s needs a value after %s", tool, name)
			return ""
		}
		return args[*i]
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return opts, append(rest, args[i+1:]...)
		case a == "-" || !strings.HasPrefix(a, "-"):
			if o.style == goFlag {
				return opts, append(rest, args[i:]...)
			}
			rest = append(rest, a)
		case o.style == goFlag:
			name, value, has := strings.Cut(strings.TrimPrefix(a[1:], "-"), "=")
			name = "-" + name
			switch {
			case values[name] && has:
				opts = append(opts, option{name, value})
			case values[name]:
				opts = append(opts, option{name, next(&i, a)})
			case flags[name] && !has:
				opts = append(opts, option{name: name})
			default:
				bad(a)
			}
		case flags[a]:
			opts = append(opts, option{name: a})
		case values[a]:
			opts = append(opts, option{a, next(&i, a)})
		case strings.HasPrefix(a, "--"):
			name, value, has := strings.Cut(a, "=")
			if !has || !values[name] || o.style == gnuGap {
				bad(a)
				continue
			}
			opts = append(opts, option{name, value})
		case o.style == exact:
			if opt, ok := joinedOption(o.joined, a); ok {
				opts = append(opts, opt)
			} else {
				bad(a)
			}
		default:
			for j := 1; j < len(a); j++ {
				name := "-" + a[j:j+1]
				if flags[name] {
					opts = append(opts, option{name: name})
					continue
				}
				if !values[name] {
					bad(a)
					break
				}
				value := a[j+1:]
				if value == "" {
					value = next(&i, name)
				}
				opts = append(opts, option{name, value})
				break
			}
		}
	}
	return opts, rest
}

// joinedOption matches the longest option name that starts the word.
func joinedOption(names, word string) (option, bool) {
	best, found := "", false
	for name := range strings.FieldsSeq(names) {
		name, bare := strings.CutSuffix(name, "?")
		if strings.HasPrefix(word, name) && (bare || word != name) && len(name) > len(best) {
			best, found = name, true
		}
	}
	return option{best, strings.TrimPrefix(word, best)}, found
}

func set(names string) map[string]bool {
	m := map[string]bool{}
	for n := range strings.FieldsSeq(names) {
		m[n] = true
	}
	return m
}
