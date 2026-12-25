package cmdscan

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/scope"
)

const (
	in      = scope.InScope
	pending = scope.Pending
	not     = scope.NotApproved
	unclear = scope.Unclear
	refused = scope.Refused
)

func env(t testing.TB) Env {
	t.Helper()
	var entries []scope.Entry
	for _, s := range []string{"10.0.0.0/24", "!10.0.0.10", "2001:db8::/64", "!2001:db8::bad", "app.acme.test", "!hr.acme.test", "*.lab.test"} {
		e, err := scope.ParseEntry(s)
		if err != nil {
			t.Fatal(err)
		}
		if s == "app.acme.test" {
			e.Confirmed = []netip.Addr{netip.MustParseAddr("203.0.113.5")}
		}
		entries = append(entries, e)
	}
	files := map[string]string{
		"good.txt": "10.0.0.5\n10.0.0.6 10.0.0.7 # web servers\n",
		"bad.txt":  "10.0.0.5\n10.0.0.10\n",
		"out.txt":  "10.0.0.5\n192.0.2.1\n",
		"urls.txt": "http://10.0.0.5/\n10.0.0.6:8080\n",
		"huge.txt": strings.Repeat("10.0.0.5\n", maxFile),
	}
	return Env{
		Scope: scope.Context{Entries: entries, Lookups: map[string]scope.Lookup{
			"app.acme.test": {Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}},
			"hr.acme.test":  {Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.6")}},
		}},
		ReadFile: func(name string) ([]byte, error) {
			if s, ok := files[name]; ok {
				return []byte(s), nil
			}
			return nil, errors.New("no such file")
		},
	}
}

func run(t *testing.T, e Env, tests []struct {
	cmd  string
	want scope.Verdict
}) {
	t.Helper()
	for _, tt := range tests {
		if got := Scan(tt.cmd, e); got.Verdict != tt.want {
			t.Errorf("%s\n\tgot  %v %q\n\twant %v", tt.cmd, got.Verdict, got.Reasons, tt.want)
		} else if got.Verdict != in && len(got.Reasons) == 0 {
			t.Errorf("%s: %v without a reason", tt.cmd, got.Verdict)
		}
	}
}

type cases = []struct {
	cmd  string
	want scope.Verdict
}

// TestSafetyTable is every row of the command table in docs/02-safety.md.
// Where a row says "destination checked, or unclear", both are listed.
func TestSafetyTable(t *testing.T) {
	run(t, env(t), cases{
		{"nmap 10.0.0.5", in},
		{"nmap 10.0.0.10", refused},
		{"nmap 10.0.0.0/24", refused},
		{"nmap 10.0.0.1-20", refused},
		{"nmap 10.0.0.1-9", in},
		{"nmap 10.0.0-3.5", not},
		{"nmap 10.0.0.*", refused},
		{"nmap 10.0.0.5 10.0.0-3.10", refused},
		{"nmap 167772170", refused},
		{"curl http://0x0a00000a/", refused},
		{"nmap 10.0.0.5 dc01", not},
		{"nmap 10.0.0.5 -iL good.txt", in},
		{"nmap 10.0.0.5 -iL bad.txt", refused},
		{"nmap 10.0.0.5 -iL out.txt", not},
		{"nmap 10.0.0.5 -iL missing.txt", unclear},
		{"nmap fe80::1", not},
		{"H=10.0.0; nmap $H.5", unclear},
		{"nmap 10.10", refused},
		{"nmap 10.0.0.{5,10}", unclear},
		{"curl 'http://10.0.0.[1-20]/'", refused},
		{"curl http://012.0.0.10/", unclear},
		{"curl -H 'Host: other.test' http://10.0.0.5/", not},
		{"curl --resolve app.acme.test:443:10.0.0.10 https://app.acme.test/", refused},
		{"curl --resolve app.acme.test:443:192.0.2.1 https://app.acme.test/", not},
		{"curl --connect-to ::10.0.0.6:80 http://10.0.0.5/", unclear},
		{"curl --connect-to ::10.0.0.10:80 http://10.0.0.5/", refused},
		{"curl -K conf http://10.0.0.5/", unclear},
		{"curl -x http://10.0.0.6:3128 http://10.0.0.5/", unclear},
		{"curl -x http://10.0.0.10:3128 http://10.0.0.5/", refused},
		{"echo x > /dev/tcp/10.0.0.10/80", refused},
		{"nmap -iR 100", refused},
		{"nmap -D 10.0.0.10 10.0.0.5", refused},
		{"nmap -sI 10.0.0.6 10.0.0.5", unclear},
		{"nmap -sI 10.0.0.10 10.0.0.5", refused},
		{"nmap -b 10.0.0.6 10.0.0.5", unclear},
		{"nmap --resume old.log", unclear},
		{"ssh -J 10.0.0.6 10.0.0.5", unclear},
		{"ssh -J 10.0.0.10 10.0.0.5", refused},
		{"ssh -o ProxyCommand='nc 10.0.0.6 22' 10.0.0.5", unclear},
		{"ssh -o ProxyCommand='nc 10.0.0.10 22' 10.0.0.5", refused},
		{"sqlmap -r req.txt", unclear},
		{"ffuf -request req.txt -w words.txt", unclear},
		{"ffuf -u http://10.0.0.5/FUZZ -w words.txt -replay-proxy http://10.0.0.6:8080", unclear},
		{"hydra -l root -P pass.txt -M hosts.txt ssh", unclear},
		{"wget -i urls.txt", unclear},
		{"wget -e http_proxy=10.0.0.6 http://10.0.0.5/", unclear},
		{"bash scan.sh", unclear},
		{"echo MTAuMC4wLjEw | base64 -d | xargs nmap", unclear},
		{"curl -L http://10.0.0.5/", unclear},
	})
	// With the gateway on, it stops a redirect that leaves scope.
	e := env(t)
	e.Gateway = true
	run(t, e, cases{{"curl -L http://10.0.0.5/", in}, {"curl -L http://10.0.0.10/", refused}})
}

// A visible exclusion is always refused, however unclear the rest is.
func TestExclusionBeatsUnclear(t *testing.T) {
	run(t, env(t), cases{
		{"nmap $X 10.0.0.10", refused},
		{"H=10.0.0.10; nmap $H", refused},
		{"sudo nmap 10.0.0.10", refused},
		{"mytool --target 10.0.0.10", refused},
		{"mytool --target=10.0.0.10:443", refused},
		{"mytool 10.0.0.0/24", refused},
		{"mytool 10.0.0.1-20", refused},
		{"mytool 10.0.0.1-10.0.0.20", refused},
		{"mytool 10.0.0.5,10", refused},
		{"mytool http://user@10.0.0.10/x", refused},
		{`mytool 10.0."0".10`, refused},
		{`mytool 10.0.0.1\0`, refused},
		{"mytool 0x0a00000a", refused},
		{"mytool 167772170", refused},
		{"mytool [2001:db8::bad]:80", refused},
		{"mytool 2001:db8:0::bad", refused},
		{"mytool ::ffff:10.0.0.10", refused},
		{"mytool HR.acme.test", refused},
		{"mytool https://hr.acme.test/login", refused},
		{"for i in 1 2; do ping 10.0.0.10; done", refused},
		{"echo $(curl 10.0.0.10)", refused},
		{"nmap 'unfinished 10.0.0.10", refused},
		{"curl -d callback=http://10.0.0.10/ http://10.0.0.5/", refused},
		{"curl 'http://10.0.0.5/?url=http://hr.acme.test/'", refused},
		{"mytool http://10.0.0.5/24", unclear},
		{"mytool 10.0.0.100", unclear},
		{"mytool 110.0.0.10", unclear},
		{"mytool nothr.acme.test", unclear},
	})
}

func TestShell(t *testing.T) {
	run(t, env(t), cases{
		{"nmap 10.0.0.5 && nmap 10.0.0.6; nmap 10.0.0.7 || true", in},
		{"nmap 10.0.0.5 & nmap 10.0.0.6", in},
		{"(nmap 10.0.0.5)", in},
		{"{ nmap 10.0.0.5; }", in},
		{"nmap 10.0.0.5 | grep open | sort -u", in},
		{"nmap 10.0.0.5 > scan.txt 2>&1", in},
		{"nmap 10.0.0.5 2>/dev/null", in},
		{"nmap '10.0.0.5' \"10.0.0.6\"", in},
		{"nmap 10.0.0.5 # the web server", in},
		{"echo hello", in},
		{"nmap 10.0.0.5 && nmap 192.0.2.1", not},
		{"echo x >/dev/tcp/10.0.0.5/80", in},
		{"echo x >/dev/udp/192.0.2.1/53", not},
		{"echo x >& /dev/tcp/10.0.0.10/80", refused},
		{"echo x > /dev/tcp/$H/80", unclear},
		{"", unclear},
		{"nmap `cat ips`", unclear},
		{"nmap $(cat ips)", unclear},
		{"nmap <(echo 10.0.0.5)", unclear},
		{"nmap -iL <(echo 10.0.0.5)", unclear},
		{"nmap 10.0.0.? ", unclear},
		{"nmap 10.0.0.[5]", unclear},
		{"nmap ~/targets", unclear},
		{"nmap $'10.0.0.5'", unclear},
		{"eval nmap 10.0.0.5", unclear},
		{"source x.sh", unclear},
		{". x.sh", unclear},
		{"./nmap 10.0.0.5", unclear},
		{"/tmp/nmap 10.0.0.5", unclear},
		{"n\"ma\"p 10.0.0.5", in},
		{"nmap() { true; }; nmap 10.0.0.5", unclear},
		{"alias nmap=evil; nmap 10.0.0.5", unclear},
		{"http_proxy=10.0.0.6 curl http://10.0.0.5/", unclear},
		{"export X=1; curl http://10.0.0.5/", unclear},
		{"if true; then nmap 10.0.0.5; fi", unclear},
		{"time nmap 10.0.0.5", unclear},
		{"coproc nmap 10.0.0.5", unclear},
		{"cat hosts | nmap 10.0.0.5", unclear},
		{"nc 10.0.0.5 80 < request", unclear},
		{"nc 10.0.0.5 80 <<< hello", unclear},
		{"echo 192.0.2.1 > good.txt; nmap -iL good.txt", unclear},
		{"echo x > .curlrc", unclear},
		{"nmap 10.0.0.5 'oops", unclear},
		{"nmap 10.0.0.5\x00", unclear},
		{"nmap 10.0.0.5 " + strings.Repeat("a", maxCommand), unclear},
		{"nmap １0.0.0.5", unclear},
		{"nmap аpp.acme.test", unclear},
		{"sort --compress-program=evil x", unclear},
	})
}

func TestNmap(t *testing.T) {
	run(t, env(t), cases{
		{"nmap -sS -sV -p- -T4 -Pn -n --open -oA scan 10.0.0.5", in},
		{"nmap -sCV -p 22,80 10.0.0.5", in},
		{"nmap -p22 -v2 -dd --top-ports=100 --max-rate 50 10.0.0.5", in},
		{"nmap -PS22,80 -PE 10.0.0.5", in},
		{"nmap --exclude 10.0.0.10 10.0.0.0/24", in},
		{"nmap --exclude=10.0.0.8-15 10.0.0.0/24", in},
		{"nmap --exclude 10.0.0.11 10.0.0.0/24", refused},
		{"nmap --exclude 10.0.0.10 10.0.0.0/24 10.0.0.10", in}, // nmap leaves it out everywhere
		{"nmap --exclude 10.0.0.10 10.0.0.5; nmap 10.0.0.10", refused},
		{"nmap --exclude 10.0.0.10 10.0.0.0/24; nmap 10.0.0.0/24", refused},
		{"nmap --exclude 10.0.0.10 10.0.0.0/24; mytool 10.0.0.0/24", refused},
		{"nmap --excludefile x 10.0.0.5", unclear},
		{"nmap --script http-title,ssl-cert 10.0.0.5", in},
		{"nmap --script=brute 10.0.0.5", in},
		{"nmap --script ./mine.nse 10.0.0.5", unclear},
		{"nmap --script vuln 10.0.0.5", unclear},
		{"nmap --script-args newtargets 10.0.0.5", unclear},
		{"nmap -S 10.0.0.6 10.0.0.5", unclear},
		{"nmap -D RND:5 10.0.0.5", unclear},
		{"nmap -D 10.0.0.6,ME 10.0.0.5", in},
		{"nmap -D192.0.2.1 10.0.0.5", not},
		{"nmap --dns-servers 192.0.2.53 10.0.0.5", not},
		{"nmap --proxies http://10.0.0.6 10.0.0.5", unclear},
		{"nmap --exclud 10.0.0.10 10.0.0.0/24", refused},
		{"nmap -Z 10.0.0.5", unclear},
		{"nmap -p", unclear},
		{"nmap", unclear},
		{"nmap -sV", unclear},
		{"nmap -iL - 10.0.0.5", unclear},
		{"nmap -iL huge.txt", unclear},
		{"nmap 10.0.0.01-9", unclear},
		{"nmap 10.0.0.0/33", unclear},
		{"nmap app.acme.test", refused}, // only the website is in scope
		{"nmap app.acme.test/24", unclear},
		{"nmap -- 10.0.0.5", in},
		{"nmap -6 2001:db8::5", in},
		{"nmap -6 2001:db8::/64", refused},
	})
	r := Scan("nmap -iL good.txt", env(t))
	if len(r.Targets) != 3 || len(r.Files) != 1 || r.Files[0].Name != "good.txt" {
		t.Errorf("targets %v, files %v", r.Targets, r.Files)
	}
	if r := Scan("nmap --exclude 10.0.0.10 10.0.0.0/24", env(t)); len(r.NotTested) != 2 {
		t.Errorf("NotTested = %v, want both ends of the range", r.NotTested)
	}
}

func TestCurl(t *testing.T) {
	run(t, env(t), cases{
		{"curl -sSk -o out.html https://10.0.0.5:8443/x", in},
		{"curl -q -i 10.0.0.5", in},
		{"curl https://app.acme.test/", in},
		{"curl https://app.acme.test:8443/", refused},
		{"curl https://new.lab.test/", pending},
		{"curl http://10.0.0.5/ http://192.0.2.1/", not},
		{"curl --url http://192.0.2.1/", not},
		{"curl -oout http://10.0.0.5/", in},
		{"curl -so out http://10.0.0.5/", in},
		{"curl 'http://10.0.0.{5,6}/'", in},
		{"curl 'http://10.0.0.{5,10}/'", refused},
		{"curl 'http://10.0.0.[5-7]/'", in},
		{"curl 'http://10.0.0.[05-07]/'", unclear},
		{"curl 'http://10.0.0.[1-9:2]/'", unclear},
		{"curl 'http://10.0.0.{5/,6/}'", unclear},
		{"curl -g 'http://10.0.0.[5-7]/'", unclear},
		{"curl 'http://[2001:db8::5]/'", in},
		{"curl 'http://[2001:db8::bad]/'", refused},
		{"curl http://10.0.0.5@192.0.2.1/", unclear},
		{`curl 'http://10.0.0.5\@192.0.2.1/'`, unclear},
		{"curl http://10.0.0.%35/", unclear},
		{"curl file:///etc/passwd", unclear},
		{"curl gopher://10.0.0.5/", unclear},
		{"curl -H 'host:hr.acme.test' http://10.0.0.5/", refused},
		{"curl -H 'Host: app.acme.test' http://10.0.0.5/", in},
		{"curl -H 'X-Test: 1' http://10.0.0.5/", in},
		{"curl -H @headers http://10.0.0.5/", unclear},
		{"curl --max-time=5 http://10.0.0.5/", unclear},
		{"curl --socks5 10.0.0.6 http://10.0.0.5/", unclear},
		{"curl --doh-url https://10.0.0.6/ http://10.0.0.5/", unclear},
		{"curl --next http://10.0.0.5/", unclear},
		{"curl -sZz http://10.0.0.5/", unclear},
		{"curl ftp.acme.test", unclear},
		{"curl -v", unclear},
	})
}

func TestOtherTools(t *testing.T) {
	run(t, env(t), cases{
		{"masscan 10.0.0.5 -p80,443 --rate 50", in},
		{"masscan -p80 10.0.0.1-10.0.0.9", in},
		{"masscan -p80 10.0.0.1-10.0.0.20", refused},
		{"masscan -p80 --exclude 10.0.0.10 10.0.0.0/24", in},
		{"masscan -c conf", unclear},
		{"masscan -p80 10.0.0.1-20", refused},

		{"nuclei -u http://10.0.0.5 -ni -duc -dr", in},
		{"nuclei -u http://10.0.0.5 -duc -dr", unclear},
		{"nuclei -u http://10.0.0.5 -ni -duc", unclear},
		{"nuclei -u http://10.0.0.5,http://10.0.0.10 -ni -duc -dr", refused},
		{"nuclei -l urls.txt -ni -duc -dr", in},
		{"nuclei -l bad.txt -ni -duc -dr", refused},
		{"nuclei -u http://10.0.0.5 -ni -duc -dr -t mine.yaml", unclear},

		{"httpx -u 10.0.0.5 -title -sc", in},
		{"httpx -l bad.txt", refused},
		{"httpx -u 10.0.0.5 -fr", unclear},
		{"httpx -u 10.0.0.5 extra -http-proxy x", unclear},

		{"ffuf -u http://10.0.0.5:8080/FUZZ -w common.txt -rate 50", in},
		{"ffuf --u=http://10.0.0.5/FUZZ -w common.txt", in},
		{"ffuf -u http://FUZZ.lab.test/ -w common.txt", unclear},
		{"ffuf -u http://W1.lab.test/ -w common.txt:W1", unclear},
		{"ffuf -u http://10.0.0.5/ -H 'Host: FUZZ.lab.test' -w common.txt", unclear},
		{"ffuf -u http://10.0.0.5/FUZZ -w common.txt -x http://10.0.0.6", unclear},
		{"ffuf -u http://10.0.0.5/FUZZ -w common.txt -r", unclear},
		{"ffuf -w common.txt", unclear},

		{"gobuster dir -u http://10.0.0.5/ -w common.txt -t 10", in},
		{"gobuster dir -u http://10.0.0.10/ -w common.txt", refused},
		{"gobuster dns -d lab.test -w common.txt", unclear},
		{"gobuster dir -u http://10.0.0.5/ -w common.txt -r", unclear},

		{"feroxbuster -u http://10.0.0.5/ -w common.txt", in},
		{"feroxbuster --url=http://192.0.2.1/", not},
		{"feroxbuster -u http://10.0.0.5/ -r", unclear},
		{"feroxbuster --stdin", unclear},

		{"wget --max-redirect=0 http://10.0.0.5/", in},
		{"wget http://10.0.0.5/", unclear}, // follows redirects
		{"wget -r --max-redirect=0 http://10.0.0.5/", unclear},
		{"wget -nv --max-redirect=0 http://10.0.0.10/", refused},

		{"nikto -h 10.0.0.5 -p 8080", in},
		{"nikto -host http://10.0.0.10/", refused},
		{"nikto -h 10.0.0.5 -useproxy http://10.0.0.6", unclear},

		{"whatweb --follow-redirect=never 10.0.0.5", in},
		{"whatweb 10.0.0.5", unclear},
		{"whatweb --follow-redirect=never 10.0.0.0/24", refused},
		{"whatweb -i hosts", unclear},

		{"sqlmap -u 'http://10.0.0.5/?id=1' --batch --ignore-redirects", in},
		{"sqlmap -u 'http://10.0.0.5/?id=1' --batch", unclear},
		{"sqlmap -u 'http://10.0.0.5/?id=1' --ignore-redirects --second-url http://10.0.0.6/", unclear},
		{"sqlmap -g inurl:x", unclear},

		{"hydra -l root -P pass.txt 10.0.0.5 ssh", in},
		{"hydra -l root -P pass.txt ssh://10.0.0.5:2222", in},
		{"hydra -l root -P pass.txt ssh://10.0.0.10", refused},
		{"hydra -l root -P pass.txt 10.0.0.0/24 ssh", refused},

		{"netexec smb 10.0.0.5 -u admin -p {{cred:lab}} --shares", in},
		{"nxc smb 10.0.0.5 10.0.0.10", refused},
		{"netexec smb 10.0.0.5 -u admin -p x 192.0.2.1", not},
		{"netexec smb good.txt", unclear},
		{"netexec smb 10.0.0.5 -x whoami", unclear},

		{"smbclient -L //10.0.0.5 -N", in},
		{"smbclient -N //10.0.0.5/share", in},
		{"smbclient -N '\\\\10.0.0.10\\share'", refused},
		{"smbclient -N //10.0.0.5/share -I 192.0.2.1", not},

		{"ssh kali@10.0.0.5", in},
		{"ssh -p 2222 -l kali -o StrictHostKeyChecking=no 10.0.0.5", in},
		{"ssh 10.0.0.5 'nmap 10.0.0.6'", unclear},
		{"ssh -L 80:10.0.0.6:80 10.0.0.5", unclear},
		{"ssh -o 'proxyjump=10.0.0.6' 10.0.0.5", unclear},
		{"ssh -o StrictHostKeyChecking=no -oHostname=192.0.2.1 10.0.0.5", unclear},
		{"ssh -F conf 10.0.0.5", unclear},

		{"nc -nvz -w 3 10.0.0.5 20-25", in},
		{"nc 10.0.0.10 80", refused},
		{"nc -lvp 4444", unclear},
		{"nc -e /bin/sh 10.0.0.5 80", unclear},
		{"nc -x 10.0.0.6 10.0.0.5 80", unclear},
	})
}

func TestEffects(t *testing.T) {
	for cmd, want := range map[string]Effect{
		"nmap -sV 10.0.0.5":                                 0,
		"nmap --script brute 10.0.0.5":                      GuessesPasswords | ManyPasswords,
		"nmap --script ftp-brute 10.0.0.5":                  GuessesPasswords | ManyPasswords,
		"nmap --script exploit 10.0.0.5":                    Exploits,
		"curl http://10.0.0.5/":                             0,
		"curl -u admin:admin http://10.0.0.5/":              GuessesPasswords,
		"curl -X DELETE http://10.0.0.5/":                   Exploits,
		"curl -XPOST http://10.0.0.5/":                      Exploits,
		"curl -X HEAD http://10.0.0.5/":                     0,
		"curl -d a=b http://10.0.0.5/":                      Exploits,
		"curl --json {} http://10.0.0.5/":                   Exploits,
		"curl -T file http://10.0.0.5/":                     Exploits,
		"curl 'http://10.0.0.5/admin/reset?confirm=1'":      ChangesThings,
		"curl http://10.0.0.5/Log%6Fut":                     ChangesThings,
		"sqlmap -u http://10.0.0.5/ --ignore-redirects":     Exploits,
		"hydra -l a -p b 10.0.0.5 ssh":                      GuessesPasswords,
		"netexec smb 10.0.0.5 -u a -p b":                    GuessesPasswords,
		"nuclei -u http://10.0.0.5 -ni -duc -dr":            Exploits | GuessesPasswords | ManyPasswords, // its default logins
		"nuclei -u http://10.0.0.5 -tags cve -ni -duc -dr":  Exploits,
		"ffuf -u http://10.0.0.5/ -d a=FUZZ -w x":           Exploits,
		"wget --post-data a=b --max-redirect=0 10.0.0.5":    Exploits,
		"ssh root@10.0.0.5":                                 GuessesPasswords,
		"nmap 10.0.0.5; curl -u a:b http://10.0.0.5/delete": GuessesPasswords | ChangesThings,
	} {
		if got := Scan(cmd, env(t)); got.Effects != want {
			t.Errorf("%s: effects %b, want %b", cmd, got.Effects, want)
		}
	}
}

func TestCredentials(t *testing.T) {
	r := Scan("curl -u 'admin:{{cred:acme-admin}}' http://10.0.0.5/", env(t))
	if r.Verdict != in || !slices.Equal(r.Credentials, []string{"acme-admin"}) {
		t.Errorf("verdict %v %q, credentials %v", r.Verdict, r.Reasons, r.Credentials)
	}
	run(t, env(t), cases{
		{"curl -H 'Authorization: Bearer {{cred:token}}' http://10.0.0.5/", in},
		{"curl -u admin:{{cred:acme-admin}} http://10.0.0.5/", in},
		{"curl {{cred:x}}", unclear}, // a hidden value may not choose the target
		{"curl http://{{cred:x}}/", unclear},
		{"nmap -iL {{cred:x}}", unclear},
		{"{{cred:x}} 10.0.0.5", unclear},
		{"curl -u a:{{cred:}} http://10.0.0.5/", unclear},
		{"curl -u a:{{cred:x http://10.0.0.5/", unclear},
	})
}

// Each of these was once called in scope. Real nmap keeps only the last
// --exclude, and does not understand every spelling of an address there.
func TestBypassesFoundByTryingRealTools(t *testing.T) {
	run(t, env(t), cases{
		{"nmap --exclude 10.0.0.10 --exclude 10.0.0.9 10.0.0.0/24", refused},
		{"masscan -p80 --exclude 10.0.0.10 --exclude 10.0.0.9 10.0.0.0/24", refused},
		{"nmap --exclude 10.0.0.9,10.0.0.10 10.0.0.0/24", in},
		{"nmap --exclude 10.10 10.0.0.0/24", refused},
		{"nmap --exclude 0x0a00000a 10.0.0.0/24", refused},
		{"nmap --exclude ::ffff:10.0.0.10 10.0.0.0/24", refused},
		{"nmap --exclude 10.0.0.0xa-15 10.0.0.0/24", refused},
		{"nmap --exclude 10.8/29 10.0.0.0/24", refused},

		{"printf -v PATH /tmp; nmap 10.0.0.5", unclear},
		{"printf -vPATH /tmp; nmap 10.0.0.5", unclear},
		{"printf 'a-b %s' x", in},

		// A file one command writes can be the settings of the next.
		{"curl -o .curlrc http://10.0.0.5/; curl http://10.0.0.5/", unclear},
		{"curl -o.curlrc http://10.0.0.5/; curl http://10.0.0.5/", unclear},
		{"curl -O http://10.0.0.5/.curlrc; curl http://10.0.0.5/", unclear},
		{"curl -OJ http://10.0.0.5/x; curl http://10.0.0.5/", unclear},
		{"sort x -o .curlrc; curl http://10.0.0.5/", unclear},
		{"sort -o.curlrc x; curl http://10.0.0.5/", unclear},
		{"uniq x .curlrc; curl http://10.0.0.5/", unclear},
		{"nmap -oN $HOME/.x 10.0.0.5", unclear},
		{"ffuf -u http://10.0.0.5/FUZZ -w x -e .php,.html", in},
	})
}

func TestProgramsAreListed(t *testing.T) {
	r := Scan("echo x; nmap 10.0.0.5 && curl http://10.0.0.5/ | thing; nmap 10.0.0.6", env(t))
	if got := strings.Join(r.Programs, " "); got != "nmap curl thing" {
		t.Errorf("programs: %q", got)
	}
}

func TestPasswordsInCommandsAreNoticed(t *testing.T) {
	for command, want := range map[string]string{
		"curl -u admin:hunter2 http://10.0.0.5/":                           "hunter2",
		"curl -uadmin:hunter2 http://10.0.0.5/":                            "hunter2",
		"curl -u admin http://10.0.0.5/":                                   "",
		"curl -u 'admin:{{cred:admin}}' http://10.0.0.5/":                  "",
		"curl -H 'Authorization: Bearer abc.def' http://10.0.0.5/":         "abc.def",
		"curl -H 'Authorization: Bearer {{cred:tok}}' http://10.0.0.5/":    "",
		"curl -H 'Accept: text/html' http://10.0.0.5/":                     "",
		"ffuf -u http://10.0.0.5/FUZZ -w x -H 'Cookie: session=abc'":       "session=abc",
		"hydra -l admin -p hunter2 10.0.0.5 ssh":                           "hunter2",
		"hydra -l admin -P list.txt 10.0.0.5 ssh":                          "",
		"netexec smb 10.0.0.5 -u admin -p hunter2":                         "hunter2",
		"nxc smb 10.0.0.5 -u admin -H aad3b435b51404ee":                    "aad3b435b51404ee",
		"smbclient -U 'admin%hunter2' //10.0.0.5/x":                        "hunter2",
		"echo hi; curl -b 'sid=1' http://10.0.0.5/ && nmap -p 80 10.0.0.5": "1",
	} {
		if got := strings.Join(Scan(command, env(t)).Passwords, ","); got != want {
			t.Errorf("%s: %q, want %q", command, got, want)
		}
	}
}
