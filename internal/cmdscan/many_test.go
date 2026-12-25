package cmdscan

import (
	"errors"
	"testing"
)

var errNoFile = errors.New("no such file")

func TestManyPasswords(t *testing.T) {
	for want, commands := range map[bool][]string{
		true: {
			"hydra -l admin -P list.txt 10.0.0.5 ssh",
			"hydra -l admin -Plist.txt 10.0.0.5 ssh",
			"hydra -L users.txt -p x 10.0.0.5 ssh",
			"hydra -C pairs.txt 10.0.0.5 ssh",
			"hydra -l admin -p x -e nsr 10.0.0.5 ssh",
			"hydra -l admin -x 4:4:1 10.0.0.5 ssh",
			"hydra -R",
			"/usr/bin/hydra -l admin -P list.txt 10.0.0.5 ssh",
			"sudo hydra -l admin -P list.txt 10.0.0.5 ssh",
			"timeout 60 hydra -l admin -P list.txt 10.0.0.5 ssh",
			"bash -c 'hydra -l admin -P list.txt 10.0.0.5 ssh'",
			"echo hi; hydra -l admin -P list.txt 10.0.0.5 ssh",
			"netexec smb 10.0.0.5 -u admin -p passwords.txt",
			"netexec smb 10.0.0.5 -u admin -p /usr/share/wordlists/rockyou",
			"nxc smb 10.0.0.5 -u admin -p one two",
			"crackmapexec smb 10.0.0.5 -u admin -p passwords.txt",
			"nmap --script brute 10.0.0.5",
			"nmap --script ssh-brute 10.0.0.5",
			"nmap --script 'default or brute' 10.0.0.5",
			"nmap --script 'ssh-*' 10.0.0.5",
			"nmap --script intrusive 10.0.0.5",
			"nmap --script all 10.0.0.5",
			"ffuf -u http://10.0.0.5/login -d 'user=admin&pass=FUZZ' -w list.txt",
			"ffuf -u http://10.0.0.5/login -d 'user=admin&password=PW' -w list.txt:PW",
			`ffuf -u http://10.0.0.5/login -d '{"user":"admin","password":"FUZZ"}' -w list.txt`,
			"ffuf -u 'http://10.0.0.5/login?u=a&passwd=FUZZ' -w list.txt",
			"ffuf -u http://10.0.0.5/ -H 'Authorization: Basic FUZZ' -w list.txt",
			"nuclei -u http://10.0.0.5 -ni -duc -dr",
			"nuclei -u http://10.0.0.5 -tags default-login -ni -duc -dr",
			"for p in $(cat list.txt); do curl -u admin:$p http://10.0.0.5/; done",
			"while read p; do smbclient -L 10.0.0.5 -U admin%$p; done < list.txt",
			"cat list.txt | xargs -I{} curl -u admin:{} http://10.0.0.5/",
			"medusa -h 10.0.0.5 -u admin -P list.txt -M ssh",
			"ncrack -U users.txt ssh://10.0.0.5",
			"kerbrute passwordspray users.txt x",
			"wpscan --url http://10.0.0.5 --passwords list.txt",
		},
		false: { // a single login, or none
			"hydra -l admin -p x 10.0.0.5 ssh",
			"sudo hydra -l admin -p x 10.0.0.5 ssh",
			"netexec smb 10.0.0.5 -u admin -p x",
			"netexec smb 10.0.0.5 -u admin -H aad3b435b51404ee",
			"curl -u 'admin:{{cred:web}}' http://10.0.0.5/",
			"wget --user a --password b http://10.0.0.5/",
			"ssh root@10.0.0.5",
			"smbclient -L 10.0.0.5 -U admin%x",
			"medusa -h 10.0.0.5 -u admin -p x -M ssh",
			"if curl -u a:b http://10.0.0.5/; then echo in; fi",
			"for h in a b; do curl http://10.0.0.5/$h; done",
			"nmap -sV 10.0.0.5",
			"nmap --script default,http-title 10.0.0.5",
			"nmap --script 'smb-enum-*' 10.0.0.5",
			"nmap --script dns-brute 10.0.0.5",
			"ffuf -u http://10.0.0.5/FUZZ -w list.txt",
			"ffuf -u 'http://10.0.0.5/?id=FUZZ' -w list.txt",
			"ffuf -u http://10.0.0.5/ -d 'id=FUZZ' -w list.txt",
			"gobuster dir -u http://10.0.0.5 -w passwords.txt",
			"nuclei -u http://10.0.0.5 -tags cve -ni -duc -dr",
			"nuclei -u http://10.0.0.5 -etags default-login -ni -duc -dr",
			"echo hydra -P list.txt",
			"kerbrute userenum users.txt",
		},
	} {
		for _, c := range commands {
			got := Scan(c, env(t)).Effects
			if got&ManyPasswords != 0 != want {
				t.Errorf("%s: many passwords %v, want %v", c, !want, want)
			}
			if got&ManyPasswords != 0 && got&GuessesPasswords == 0 {
				t.Errorf("%s: does not count as password guessing", c)
			}
		}
	}
}

func TestPasswordFileThatExists(t *testing.T) {
	e := env(t)
	e.ReadFile = func(name string) ([]byte, error) {
		if name == "secrets" {
			return []byte("a\nb\n"), nil
		}
		return nil, errNoFile
	}
	if Scan("netexec smb 10.0.0.5 -u admin -p secrets", e).Effects&ManyPasswords == 0 {
		t.Error("netexec reads a file with this name as a list")
	}
	if Scan("netexec smb 10.0.0.5 -u admin -p Secrets", e).Effects&ManyPasswords != 0 {
		t.Error("this is one password")
	}
}

func TestOneLoginOnManyMachines(t *testing.T) {
	for want, commands := range map[bool][]string{
		true: {
			"netexec smb 10.0.0.0/28 -u admin -p x",
			"netexec smb 10.0.0.1-3 -u admin -H aad3b435b51404ee",
			"nxc smb 10.0.0.5 10.0.0.6 -u admin -p x",
			"sudo nxc smb 10.0.0.0/28 -u admin -p x",
			"bash -c 'nxc smb 10.0.0.0/28 -u admin -p x'",
			"crackmapexec smb 10.0.0.0/28 -u admin -p x",
			"nxc smb $HOSTS -u admin -p x",
			"hydra -l admin -p x -M hosts.txt ssh",
			"hydra -l admin -p x 10.0.0.0/28 ssh",
			"medusa -H hosts.txt -u admin -p x -M ssh",
			"curl -u {{cred:web}} http://10.0.0.5/ http://10.0.0.6/",
			"for h in 10.0.0.5 10.0.0.6; do ssh root@$h; done",
		},
		false: {
			"netexec smb 10.0.0.5 -u admin -p x",
			"netexec smb 10.0.0.0/28",
			"curl -u {{cred:web}} http://10.0.0.5/a http://10.0.0.5/b",
			"curl -u {{cred:web}} --resolve app.test:80:10.0.0.5 http://app.test/",
			"smbclient -L files -I 10.0.0.5 -U {{cred:web}}",
			"curl http://10.0.0.5/ http://10.0.0.6/",
			"nmap 10.0.0.0/28; curl -u {{cred:web}} http://10.0.0.5/",
		},
	} {
		for _, c := range commands {
			if got := Scan(c, env(t)).Effects&ManyPasswords != 0; got != want {
				t.Errorf("%s: warns %v, want %v", c, got, want)
			}
		}
	}
}
