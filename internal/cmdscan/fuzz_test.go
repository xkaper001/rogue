package cmdscan

import (
	"regexp"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/scope"
)

// spellings are supported ways to write something excluded.
var spellings = []string{
	"10.0.0.10", "10.10", "10.0.10", "167772170", "0x0a00000a", "0xa.0.0.0xa", "::ffff:10.0.0.10",
	"2001:db8::bad", "2001:DB8:0:0::BAD", "hr.acme.test", "HR.Acme.Test.",
}

// places put a target into a command. All of them are commands Rogue reads.
var places = []string{
	"nmap %", "nmap -sV 10.0.0.5 %", "nmap -p 80 -- %", "nmap -D % 10.0.0.5", "nmap --dns-servers % 10.0.0.5",
	"nmap '%'", `nmap "%"`, "true && nmap %", "(nmap %)", "nmap 10.0.0.5; nmap % | grep open",
	"masscan -p80 %", "curl %", "curl http://%/x", "curl -s http://10.0.0.5/ https://%:8443",
	"curl --url http://%/", "curl 'http://{10.0.0.5,%}/'", "curl -H 'Host: %' http://10.0.0.5/",
	"wget --max-redirect=0 http://%/", "nuclei -ni -duc -dr -u http://%", "nuclei -ni -duc -dr -u http://10.0.0.5,http://%",
	"httpx -u %", "ffuf -w w.txt -u http://%/FUZZ", "gobuster dir -w w.txt -u http://%/", "feroxbuster -u http://%/",
	"nikto -h %", "whatweb --follow-redirect=never %", "sqlmap --ignore-redirects -u 'http://%/?id=1'",
	"hydra -l a -p b % ssh", "hydra -l a -p b ssh://%", "netexec smb %", "smbclient -N //%/share", "smbclient -L %",
	"ssh root@%", "ssh %", "nc % 80", "echo x > /dev/tcp/%/80", "echo x >& /dev/udp/%/53",
}

func bracket(place, addr string) string {
	if strings.Count(addr, ":") > 1 && strings.Contains(place, "//%") {
		return "[" + addr + "]"
	}
	return addr
}

// Every supported spelling, in every place, must keep an exclusion out.
func TestExclusionInEveryPlace(t *testing.T) {
	e := env(t)
	for _, gateway := range []bool{false, true} {
		e.Gateway = gateway
		for _, place := range places {
			for _, a := range spellings {
				cmd := strings.ReplaceAll(place, "%", bracket(place, a))
				if r := Scan(cmd, e); r.Verdict < scope.Unclear {
					t.Errorf("%s = %v %q", cmd, r.Verdict, r.Reasons)
				}
			}
			// The same command must work for an allowed address, or the check
			// above proves nothing.
			ok := strings.ReplaceAll(place, "%", "10.0.0.6")
			if r := Scan(ok, e); r.Verdict != scope.InScope {
				t.Errorf("%s = %v %q, want in scope", ok, r.Verdict, r.Reasons)
			}
		}
	}
}

var (
	plainExcluded = regexp.MustCompile(`(^|[^0-9A-Za-z.:_-])(10\.0\.0\.10|167772170|0x0a00000a|hr\.acme\.test|2001:db8::bad)($|[^0-9A-Za-z.:_-])`)
	outsideAddr   = regexp.MustCompile(`(^|[^0-9A-Za-z.:_-])(192\.0\.2\.1)($|[^0-9A-Za-z.:_-])`)
)

// FuzzScan looks for a crash, and for a command that shows an exclusion and is
// still called in scope.
func FuzzScan(f *testing.F) {
	for i, place := range places {
		f.Add(strings.ReplaceAll(place, "%", spellings[i%len(spellings)]))
		f.Add(strings.ReplaceAll(place, "%", "10.0.0.6"))
	}
	for _, s := range []string{"nmap $X 10.0.0.{5,10}", "curl 'http://10.0.0.[1-20]/'", "nmap -iL good.txt", "a() { b; }", "nmap 10.0.0.1-20,5 `x` <<E\nE\n"} {
		f.Add(s)
	}
	e := env(f)
	f.Fuzz(func(t *testing.T, cmd string) {
		r := Scan(cmd, e)
		if r.Verdict != scope.InScope {
			if len(r.Reasons) == 0 {
				t.Errorf("%q: %v without a reason", cmd, r.Verdict)
			}
			return
		}
		if plainExcluded.MatchString(cmd) && !strings.Contains(cmd, "--exclude") && !strings.Contains(cmd, "#") {
			t.Errorf("%q names an exclusion and is in scope", cmd)
		}
		for _, target := range r.Targets {
			if target.Verdict != scope.InScope {
				t.Errorf("%q: %s is %v but the command is in scope", cmd, target.Target, target.Verdict)
			}
		}
	})
}

// FuzzTarget puts any text where a target goes.
func FuzzTarget(f *testing.F) {
	for _, s := range append([]string{"10.0.0.1-20", "10.0.0.*", "10.0.0.0/24", "192.0.2.1", "10.0.0.5"}, spellings...) {
		f.Add(uint8(0), s)
		f.Add(uint8(12), s)
	}
	e := env(f)
	f.Fuzz(func(t *testing.T, n uint8, target string) {
		cmd := strings.ReplaceAll(places[int(n)%len(places)], "%", target)
		if r := Scan(cmd, e); r.Verdict == scope.InScope && !strings.ContainsAny(cmd, "#") &&
			(plainExcluded.MatchString(cmd) || outsideAddr.MatchString(target) && len(r.Targets) == 1) {
			t.Errorf("%q is in scope: %v", cmd, r.Targets)
		}
	})
}
