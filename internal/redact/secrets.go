package redact

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Hidden stands in for a secret.
const Hidden = "[hidden]"

// secret is one way of writing a secret. The group named "x" is what is hidden,
// or everything if there is none.
type secret struct {
	*regexp.Regexp
	only func(value string) bool // nil means always
}

const (
	// words are the names of things that must stay secret.
	words = `(?:pass(?:word|wd|phrase|code)|pwd|passwort|secret|token|credential|api[_-]?key|apikey|jsessionid|phpsessid|session[_-]?(?:id|key)|connect\.sid|csrf|xsrf|` +
		`(?:access|account|admin|auth|client|consumer|deploy|encryption|license|master|private|secret|service|shared|signing|ssh|storage|webhook)[_-]?key)`
	name = `[A-Za-z0-9_.$\[\]-]*` + named
	// named is the same from the word on, which is much quicker to look for.
	named = words + `[A-Za-z0-9_.\[\]-]*`
	// whole is a name that is only secret by itself, since it is part of
	// ordinary words.
	whole = `(?:^|[^A-Za-z0-9])(?:pass|pw|psk|pin|auth|sid|sig|signature|otp)`
)

func pattern(s string, only ...func(string) bool) secret {
	p := secret{Regexp: regexp.MustCompile(s)}
	if len(only) > 0 {
		p.only = only[0]
	}
	return p
}

// secrets are tried in order. What counts is in docs/05-agent-and-decisions.md.
var secrets = []secret{
	// Private keys, also when the end was cut off.
	pattern(`(?s)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\z)`),
	pattern(`(?s)PuTTY-User-Key-File-\d.*?(?:Private-MAC: ?\S+|\z)`),
	pattern(`AGE-SECRET-KEY-1[0-9A-Za-z]+`),

	// Headers. In quotes the value ends with them.
	pattern(`(?i)"(?:[a-z-]*authori[sz]ation|cookie|set-cookie|x-[a-z-]*(?:token|key|auth|secret)[a-z-]*)\\?"\s*:\s*\[?\s*\\?"(?P<x>(?:[^"\\]|\\.)*)`),
	pattern(`(?i)'(?:[a-z-]*authori[sz]ation|cookie|set-cookie|x-[a-z-]*(?:token|key|auth|secret)[a-z-]*)\s*:\s*(?P<x>[^'\r\n]*)`),
	pattern(`(?i)"(?:[a-z-]*authori[sz]ation|cookie|set-cookie|x-[a-z-]*(?:token|key|auth|secret)[a-z-]*)\s*:\s*(?P<x>[^"\r\n]*)`),
	pattern(`(?im)(?:^|[^"'a-z-])(?:[a-z-]*authori[sz]ation|cookie|set-cookie|x-[a-z-]*(?:token|key|auth|secret)[a-z-]*)\s*:[ \t]*(?P<x>[^\r\n]+)`),
	pattern(`(?i)\b(?:bearer|negotiate|ntlm)\s+(?P<x>[A-Za-z0-9._~+/=-]{8,})`, notAWord),
	pattern(`(?i)\bbasic\s+(?P<x>[A-Za-z0-9+/_-]{4,}={0,2})`, isLogin),

	// Names and values.
	pattern(`(?i)<` + name + `(?:\s[^>]*)?>(?P<x>[^<]+)<`),
	pattern(`(?i)\bname=["']?` + name + `["']?[^<>]*?\bvalue=(?:"(?P<x>[^"]*)"|'(?P<x>[^']*)'|(?P<x>[^\s>]+))`),
	pattern(`(?i)\bvalue=(?:"(?P<x>[^"]*)"|'(?P<x>[^']*)')[^<>]*?\bname=["']?` + name),
	pattern(`(?i)` + name + `\\?["']?\s*(?:=>|:=|[:=]|%3[Dd])\s*(?:\\?"(?P<x>(?:[^"\\\r\n]|\\[^"])*)|'(?P<x>[^'\r\n]*))`),
	pattern(`(?i)` + whole + `\\?["']?\s*(?:=>|:=|[:=]|%3[Dd])\s*(?:\\?"(?P<x>(?:[^"\\\r\n]|\\[^"])*)|'(?P<x>[^'\r\n]*))`),
	pattern(`(?i)` + name + `\s*(?:=|%3[Dd])\s*(?P<x>[^\s&"'<>]+)`),
	pattern(`(?i)` + whole + `\s*(?:=|%3[Dd])\s*(?P<x>[^\s&"'<>]+)`),
	pattern(`(?i)` + name + `["']?[ \t]*:[ \t]+(?P<x>[^\s"'][^\r\n]*)`),
	pattern(`(?i)` + whole + `["']?[ \t]*:[ \t]+(?P<x>[^\s"'][^\r\n]*)`),
	pattern(`(?i)` + name + `:(?P<x>[^\s"',:/][^\s"']*)`),
	pattern(`(?i)--?` + name + `[ \t]+(?:"(?P<x>[^"]+)"|'(?P<x>[^']+)'|(?P<x>[^\s"'-][^\s"']*))`),
	pattern(`(?i)://[^\s/:@"'<>]*:(?P<x>[^\s/@"'<>]+)@`),

	// Logins in the commands and the output of tools.
	pattern(`(?i)(?:^|\s)(?:-u|--user|--proxy-user|--userpwd)[ =]?["']?[^\s:"']+:(?P<x>[^\s"']+)`),
	pattern(`(?i)\b(?:smbclient|rpcclient|smbmap|net|winexe)\b[^\r\n]*?["'\s=][^\s%"']+%(?P<x>[^\s"']+)`),
	pattern(`(?i)\b(?:hydra|medusa|ncrack|netexec|nxc|crackmapexec|cme|smbmap|sshpass|evil-winrm|mysql|mysqldump|mysqladmin|mariadb|kerbrute|ldapsearch|redis-cli|rdesktop|bloodhound-python)\b[^\r\n]*?\s(?:-p|-w|-a)\s*(?:"(?P<x>[^"]+)"|'(?P<x>[^']+)'|(?P<x>[^\s"']+))`, notAFile),
	pattern(`(?m)\\[A-Za-z0-9_.$-]+:(?P<x>\S[^\r\n]*?)(?:\s+\(Pwn3d!\))?\s*$`),

	// Keys with a known shape.
	pattern(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	pattern(`\bAIza[0-9A-Za-z_-]{35}`),
	pattern(`\bya29\.[0-9A-Za-z_-]+`),
	pattern(`\bGOCSPX-[0-9A-Za-z_-]+`),
	pattern(`\bgh[pousr]_[0-9A-Za-z]{20,}`),
	pattern(`\bgithub_pat_[0-9A-Za-z_]{20,}`),
	pattern(`\bgl(?:pat|dt|rt|cbt|ptt|ft|soat)-[0-9A-Za-z_.-]{16,}`),
	pattern(`\bxox[a-z]-[0-9A-Za-z-]{10,}`),
	pattern(`\bxapp-[0-9A-Za-z-]{10,}`),
	pattern(`hooks\.slack\.com/services/(?P<x>[0-9A-Za-z/]+)`),
	pattern(`discord(?:app)?\.com/api/webhooks/(?P<x>[0-9A-Za-z/_-]+)`),
	pattern(`\b[rs]k_(?:live|test)_[0-9A-Za-z]{10,}`),
	pattern(`\bwhsec_[0-9A-Za-z]{10,}`),
	pattern(`\bsk-[0-9A-Za-z_-]{20,}`),
	pattern(`\bSG\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}`),
	pattern(`\bnpm_[0-9A-Za-z]{30,}`),
	pattern(`\bpypi-[0-9A-Za-z_-]{30,}`),
	pattern(`\bhf_[0-9A-Za-z]{30,}`),
	pattern(`\bdo[opr]_v1_[0-9a-f]{30,}`),
	pattern(`\bshp(?:at|ca|pa|ss)_[0-9A-Fa-f]{20,}`),
	pattern(`\bhv[sbr]\.[0-9A-Za-z_-]{20,}`),
	pattern(`\b[0-9]{8,10}:AA[0-9A-Za-z_-]{30,}`),
	pattern(`\beyJ[0-9A-Za-z_-]{5,}\.[0-9A-Za-z_-]{5,}(?:\.[0-9A-Za-z_-]*)*`),

	// Password hashes.
	pattern(`[^\s:]+::[^\s:]*:[0-9A-Fa-f]{16,}:[0-9A-Fa-f]{16,}(?::[0-9A-Fa-f]+)*`),
	pattern(`\$(?:krb5[a-z0-9]*|DCC2|MSCASH2?|NETNTLM(?:v[12])?|keepass|zip2|office|pdf|ansible|bitlocker|sha1|md5|P|H|S|1|2[abxy]?|3|5|6|7|y|gy|apr1|scrypt|argon2[a-z]*|pbkdf2[a-z0-9-]*)\$[^\s:"'<>]+`),
	pattern(`\{(?:S?SHA(?:256|384|512)?|S?MD5|CRYPT|PBKDF2[A-Z0-9-]*)\}[A-Za-z0-9+/=$.]+`),
	pattern(`\b(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{96}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{56}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})\b`),

	pattern(`[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b`),
}

// notAWord lets "bearer authentication" pass.
func notAWord(s string) bool {
	return len(s) >= 20 || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz.") != "" && strings.Trim(s[1:], "abcdefghijklmnopqrstuvwxyz.") != ""
}

func isLogin(s string) bool {
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(s); err == nil {
			return strings.Contains(string(b), ":")
		}
	}
	return false
}

// notAFile keeps the name of a word list, which hydra takes with -P.
func notAFile(s string) bool {
	return !strings.Contains(s, "/") || strings.HasPrefix(s, "/") == strings.HasSuffix(s, "/")
}

// Secrets hides whatever looks like a secret. It can miss unusual formats. Text
// that went through it once comes out the same the next time.
func Secrets(text string) string {
	for _, p := range secrets {
		text = p.hide(text)
	}
	return text
}

func (p secret) hide(text string) string {
	var b strings.Builder
	last := 0
	names := p.SubexpNames()
	for _, m := range p.FindAllStringSubmatchIndex(text, -1) {
		from, to := m[0], m[1]
		for i, n := range names {
			if n == "x" {
				if from, to = m[2*i], m[2*i+1]; from >= 0 {
					break
				}
			}
		}
		if from < 0 || from == to {
			continue
		}
		value := text[from:to]
		if done(value) || p.only != nil && !p.only(value) {
			continue
		}
		b.WriteString(text[last:from])
		b.WriteString(Hidden)
		last = to
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}

// done reports whether a value is hidden already, or names a credential that
// Rogue fills in later.
func done(value string) bool {
	rest := strings.TrimSpace(placeholder.ReplaceAllString(value, ""))
	return strings.HasPrefix(value, Hidden) || rest == "" || strings.Trim(rest, `.,;:'")]}\`) == ""
}
