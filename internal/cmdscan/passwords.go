package cmdscan

import (
	"regexp"
	"slices"
	"strings"
)

// passwordOptions lists the options that carry a password. The text says what
// comes before it in the value.
var passwordOptions = map[string]map[string]string{
	"curl":      {"-u": ":", "--user": ":", "--oauth2-bearer": "", "-b": "=", "--cookie": "="},
	"wget":      {"--password": ""},
	"hydra":     {"-p": ""},
	"netexec":   {"-p": "", "-H": ""},
	"smbclient": {"-U": "%", "--user": "%"},
	"sqlmap":    {"--auth-cred": ":", "--cookie": "="},
}

var secretHeader = regexp.MustCompile(`(?i)^\s*(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|api-key)\s*:\s*(?:(?:basic|bearer|digest|token)\s+)?(.+?)\s*$`)

// passwords notes every password that is written out, so that Rogue can offer to
// keep it elsewhere, and never saves it.
func (s *scanner) passwords(tool string, opts []option) {
	for _, o := range opts {
		value := o.value
		if before, ok := passwordOptions[tool][o.name]; ok {
			if before != "" {
				_, after, found := strings.Cut(value, before)
				if !found {
					continue
				}
				value = after
			}
		} else if m := secretHeader.FindStringSubmatch(value); m != nil && (o.name == "-H" || o.name == "--header" || o.name == "--headers") {
			value = m[1]
		} else {
			continue
		}
		plain := strings.TrimSpace(placeholder.ReplaceAllString(value, ""))
		if plain != "" && plain != "\x00" && !slices.Contains(s.Passwords, value) {
			s.Passwords = append(s.Passwords, value)
		}
	}
}
