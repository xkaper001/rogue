package cmdscan

import (
	"regexp"
	"strings"
)

var hydraOptions = options{
	flags:  "-f -F -v -V -d -I -q -4 -6 -S -u -K",
	values: "-l -L -p -P -C -t -T -w -W -s -o -b -e -x",
}

var hydraURL = regexp.MustCompile(`^([a-z0-9-]+)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(:[0-9]{1,5})?/?$`)

func (s *scanner) hydra(args []string) {
	_, rest := s.read("hydra", hydraOptions, args)
	s.Effects |= GuessesPasswords
	switch len(rest) {
	case 1:
		m := hydraURL.FindStringSubmatch(rest[0])
		if m == nil {
			s.unclear("Rogue cannot read the hydra target %s", strings.ReplaceAll(rest[0], "\x00", "?"))
			return
		}
		s.reachHost(m[2])
	case 2:
		s.reachSet(rest[0], false, nil)
	default:
		s.unclear("Rogue only knows hydra with a server and a service")
	}
}

var netexecOptions = options{
	style: exact,
	flags: `--shares --users --groups --pass-pol --sessions --disks --loggedon-users --local-auth
		--continue-on-success --no-bruteforce --rid-brute`,
	values: "-u -p -H -d -t --port --timeout",
}

var netexecProtocols = set("smb ssh ldap winrm mssql ftp rdp vnc wmi nfs")

func (s *scanner) netexec(args []string) {
	if len(args) == 0 || !netexecProtocols[args[0]] {
		s.unclear("Rogue does not know this netexec protocol")
		return
	}
	opts, targets := s.read("netexec", netexecOptions, args[1:])
	for _, o := range opts {
		switch o.name {
		case "-u", "-p", "-H":
			s.Effects |= GuessesPasswords
		}
	}
	for _, t := range targets {
		if s.fileExists(t) {
			s.unclear("netexec would read targets from the file %s", t)
			continue
		}
		s.reachSet(t, true, nil)
	}
}

var smbclientOptions = options{
	flags:  "-N -g --no-pass --grepable",
	values: "-L -U -p -I -W -m -t --list --user --port --ip-address --workgroup --max-protocol --timeout",
}

var smbShare = regexp.MustCompile(`^//([^/]+)(/[^/]*)?/?$`)

func (s *scanner) smbclient(args []string) {
	opts, rest := s.read("smbclient", smbclientOptions, args)
	server := func(text string) {
		text = strings.ReplaceAll(text, `\`, "/")
		if m := smbShare.FindStringSubmatch(text); m != nil {
			text = m[1]
		}
		s.reachHost(text)
	}
	for _, o := range opts {
		switch o.name {
		case "-L", "--list":
			server(o.value)
		case "-I", "--ip-address":
			s.reachHost(o.value)
		case "-U", "--user":
			s.Effects |= GuessesPasswords
		}
	}
	if len(rest) > 0 {
		server(rest[0])
		s.extra("smbclient", rest[1:])
	}
}

var sshOptions = options{
	flags:  "-4 -6 -v -q -N -T -t -n -x -C -a -k",
	values: "-p -l -i -c -m -E -o",
}

// sshSettings cannot change where ssh connects or run anything.
var sshSettings = set(`stricthostkeychecking userknownhostsfile batchmode connecttimeout connectionattempts
	preferredauthentications pubkeyauthentication passwordauthentication kbdinteractiveauthentication
	kexalgorithms hostkeyalgorithms ciphers macs port user identitiesonly loglevel numberofpasswordprompts
	serveraliveinterval serveralivecountmax`)

func (s *scanner) ssh(args []string) {
	opts, rest := s.read("ssh", sshOptions, args)
	s.Effects |= GuessesPasswords
	for _, o := range opts {
		if o.name != "-o" {
			continue
		}
		name := o.value
		if i := strings.IndexAny(name, "= \t"); i >= 0 {
			name = name[:i]
		}
		if !sshSettings[strings.ToLower(name)] || strings.ContainsAny(o.value, "\n`$%|") {
			s.unclear("Rogue does not know what the ssh setting %s does", strings.ReplaceAll(name, "\x00", "?"))
		}
	}
	if len(rest) == 0 {
		return
	}
	s.reachHost(rest[0][strings.LastIndex(rest[0], "@")+1:])
	if len(rest) > 1 {
		s.unclear("Rogue cannot tell what a command on the other machine would reach")
	}
}

var ncOptions = options{
	flags:  "-4 -6 -n -v -z -u -N -t",
	values: "-w -p -i -q",
}

var ncPorts = regexp.MustCompile(`^[0-9]+(-[0-9]+)?$`)

func (s *scanner) nc(args []string) {
	_, rest := s.read("nc", ncOptions, args)
	if len(rest) == 0 {
		return
	}
	s.reachHost(rest[0])
	if len(rest) == 1 {
		s.unclear("nc needs a port")
	}
	for _, p := range rest[1:] {
		if !ncPorts.MatchString(p) {
			s.unclear("Rogue cannot read the port %s", strings.ReplaceAll(p, "\x00", "?"))
		}
	}
}
