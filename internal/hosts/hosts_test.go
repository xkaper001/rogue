package hosts

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xkaper001/rogue/internal/runner"
)

var ctx = context.Background()

func TestNamesThatCouldMeanSomethingElse(t *testing.T) {
	for _, name := range []string{"kali", "kali-vm.local", "10.0.0.5", "[fe80::1]", "fd00::5", "a_b"} {
		if err := (Host{Name: name}).Check(); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", "-oProxyCommand=x", "a b", "a;b", "a\nb", "$(x)", "a@b", "ssh://x", "a/b", strings.Repeat("a", 300)} {
		if (Host{Name: name}).Check() == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	for _, user := range []string{"-x", "a b", "$x", "a;b"} {
		if (Host{Name: "kali", User: user}).Check() == nil {
			t.Errorf("the user %q was accepted", user)
		}
	}
}

// fakeSSH puts a program named ssh first in the path. It writes down its
// arguments, and then does what the script says.
func fakeSSH(t *testing.T, script string) (log func() []string) {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "log")
	text := "#!/bin/sh\n{ for a; do printf '%s\\n' \"$a\"; done; echo ===; } >>'" + file + "'\n" + script
	// The check of a host must not touch the real sudo of whoever runs the tests.
	for name, content := range map[string]string{"ssh": text, "sudo": "#!/bin/sh\nexit 1\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func() []string {
		b, _ := os.ReadFile(file)
		calls := strings.Split(string(b), "===\n")
		return calls[:len(calls)-1]
	}
}

func conn(t *testing.T, h Host) *Conn {
	t.Helper()
	c, err := New(h, filepath.Join(t.TempDir(), "confirmed keys"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c
}

// lastArg runs what would run on the host here, in the way its shell would.
const lastArg = `for a; do :; done; exec sh -c "$a"`

func TestForwardingIsAlwaysOff(t *testing.T) {
	log := fakeSSH(t, lastArg)
	c := conn(t, Host{Name: "kali", User: "me"})
	if err := c.Confirm(Key{text: []byte("kali ssh-ed25519 AAAA\n")}); err != nil {
		t.Fatal(err)
	}
	_, _ = c.ReadKey(ctx, nil)
	_ = c.SignIn(ctx, nil)
	if _, err := c.script(ctx, nil, "true"); err != nil {
		t.Error(err)
	}
	_ = c.asRoot(ctx, &Terminal{Out: os.Stderr, Err: os.Stderr}, "test", "true")
	_ = c.asRoot(ctx, (&operator{}).terminal(), "test", "true")
	w, err := c.Dial("0123456789abcdef")(ctx)
	if err == nil {
		_ = w.Close()
	}
	calls := log()
	if len(calls) < 6 {
		t.Fatalf("only %d calls", len(calls))
	}
	for _, call := range calls {
		args := holdsAlways(t, call)
		for _, must := range []string{"ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "UpdateHostKeys=no"} {
			if !slices.Contains(args, must) {
				t.Errorf("%s is missing in %q", must, args)
			}
		}
		if i := slices.Index(args, "--"); i < 0 || args[i+1] != "kali" {
			t.Errorf("the name is not protected in %q", args)
		}
	}
}

// holdsAlways checks that one call of ssh begins with what always holds.
func holdsAlways(t *testing.T, call string) (args []string) {
	t.Helper()
	args = strings.Split(strings.TrimSuffix(call, "\n"), "\n")
	// The first value counts, so these must come before any other.
	for i, want := range always {
		if len(args) < 2*i+2 || args[2*i] != "-o" || args[2*i+1] != want {
			t.Fatalf("%s is not in its place in %q", want, args)
		}
	}
	return args
}

func TestArgumentsArriveAsTheyAre(t *testing.T) {
	fakeSSH(t, lastArg)
	c := conn(t, Host{Name: "kali"})
	odd := []string{"a b", "it's", "$(touch /tmp/x)", "`id`", "a\nb", `\`, `"`, "", "*", "; ls"}
	out, err := c.script(ctx, strings.NewReader("input"), `cat; for a; do printf '<%s>' "$a"; done`, odd...)
	if want := "input<" + strings.Join(odd, "><") + ">"; err != nil || out != want {
		t.Errorf("%q, %v", out, err)
	}
	out, err = c.script(ctx, nil, `head -c 3000000 /dev/zero`)
	if err != nil || len(out) != 1<<20 {
		t.Errorf("kept %d bytes, %v", len(out), err)
	}
}

func TestLookingAtAHost(t *testing.T) {
	fakeSSH(t, "echo 'Welcome to the host'; "+lastArg)
	r, err := conn(t, Host{Name: "kali"}).Look(ctx)
	if err != nil || r.System == "" || r.Kernel == "" || r.Arch == "" || r.User == "" || !slices.Contains(r.Tools, "bash") || r.NoPass {
		t.Errorf("%+v, %v", r, err)
	}
}

func TestAReportFromAHostileHost(t *testing.T) {
	r := readReport("rogue:system=Linux\nrogue:kernel=6.1\x1b[2J\nrogue:tool=nmap\nrogue:tool=nmap\nrogue:tool=evil\nrogue:arch=vax\nrogue:encrypted=surely\n"+
		"rogue:messages=x\nrogue:address="+strings.Repeat("1", 500)+"\nrogue:system\nuid=0\n", []string{"nmap"})
	if r.System != "Linux" || r.Kernel != "" || !slices.Equal(r.Tools, []string{"nmap"}) || r.Arch != "" || r.Encrypted != "unknown" || r.Address != "" || r.Root {
		t.Errorf("%+v", r)
	}
}

func TestWhichHostsCanBeUsed(t *testing.T) {
	good := Report{System: "Linux", Kernel: "5.15.0-100-generic", Arch: "amd64", Sudo: true}
	if p := good.Problem(); p != "" {
		t.Error(p)
	}
	for name, change := range map[string]func(*Report){
		"a Mac": func(r *Report) { r.System = "Darwin" }, "old": func(r *Report) { r.Kernel = "5.4.0" }, "very old": func(r *Report) { r.Kernel = "4.19" },
		"odd": func(r *Report) { r.Kernel = "x" }, "processor": func(r *Report) { r.Arch = "" }, "no sudo": func(r *Report) { r.Sudo = false },
	} {
		r := good
		change(&r)
		if r.Problem() == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	good.Root, good.Sudo = true, false
	if p := good.Problem(); p != "" {
		t.Error(p)
	}
	p := Program{SHA256: "a"}
	for want, r := range map[Need]Report{Install: {}, MustUpdate: {Installed: "a", Messages: runner.Version - 1}, MayUpdate: {Installed: "b", Messages: runner.Version}, Nothing: {Installed: "a", Messages: runner.Version}} {
		if got := r.Needs(p); got != want {
			t.Errorf("%+v: %d", r, got)
		}
	}
}

func TestWhatSSHSays(t *testing.T) {
	for said, want := range map[string]error{
		"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n...\nHost key verification failed.":                ErrChangedKey,
		"No ED25519 host key is known for kali and you have requested strict checking.\nHost key verification failed.\n": ErrUnconfirmed,
		"me@kali: Permission denied (publickey,password).":                                                               ErrSignIn,
		"ssh: Could not resolve hostname kali: nodename nor servname provided":                                           ErrUnreachable,
		"ssh: connect to host 10.0.0.1 port 22: Connection refused":                                                      ErrUnreachable,
		"ssh: connect to host 10.0.0.1 port 22: Operation timed out\n":                                                   ErrUnreachable,
	} {
		if err := explain(said, errors.New("exit status 255")); !errors.Is(err, want) {
			t.Errorf("%q: %v", said, err)
		}
	}
	if err := explain("", nil); err != nil {
		t.Error(err)
	}
	if err := explain("", errors.New("exit status 1")); err == nil {
		t.Error("a failure without words went unnoticed")
	}
}

// madeUpKey makes a key pair for a host that does not exist.
func madeUpKey(t *testing.T) (public string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "k")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, err := os.ReadFile(f + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// answering plays the ssh that meets a host with this key.
func answering(key string) string {
	return `
file= strict=
for a; do case $a in
  UserKnownHostsFile=*) file=$(printf %s "${a#*=}" | tr -d '"') ;;
  StrictHostKeyChecking=*) strict=${a#*=} ;;
esac; done
if [ "$strict" = accept-new ]; then echo "kali ` + key + `" >"$file"
elif [ -z "$file" ]; then echo 'No ED25519 host key is known for kali and you have requested strict checking.' >&2; exit 255
elif ! grep -qF "` + key + `" "$file"; then echo 'WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!' >&2; exit 255
fi
echo 'me@kali: Permission denied (publickey).' >&2; exit 255`
}

func TestTheKeyOfAHost(t *testing.T) {
	fakeSSH(t, answering(madeUpKey(t)))
	c := conn(t, Host{Name: "kali"})
	if err := c.SignIn(ctx, nil); !errors.Is(err, ErrUnconfirmed) {
		t.Errorf("signed in to a host nobody confirmed: %v", err)
	}
	k, err := c.ReadKey(ctx, nil)
	if err != nil || !strings.HasPrefix(k.Fingerprint, "SHA256:") || k.Kind != "ED25519" || k.Known || k.Changed {
		t.Fatalf("%+v, %v", k, err)
	}
	if c.Confirmed() {
		t.Error("looking was enough to accept the key")
	}
	if err := c.Confirm(k); err != nil {
		t.Fatal(err)
	}
	if k, err = c.ReadKey(ctx, nil); err != nil || !k.Known || k.Changed {
		t.Errorf("%+v, %v", k, err)
	}

	fakeSSH(t, answering(madeUpKey(t))) // set up again, or someone else
	c.ssh, _ = exec.LookPath("ssh")
	if err := c.SignIn(ctx, nil); !errors.Is(err, ErrChangedKey) {
		t.Errorf("%v", err)
	}
	old := k.Fingerprint
	if k, err = c.ReadKey(ctx, nil); err != nil || !k.Changed || k.Known || k.Fingerprint == old {
		t.Errorf("%+v, %v", k, err)
	}
	if err := c.Forget(); err != nil || c.Confirmed() {
		t.Error("the key was kept", err)
	}
	if err := c.Confirm(Key{}); err == nil {
		t.Error("confirmed nothing at all")
	}
}

func TestNamesFromSSHSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	if err := os.MkdirAll(filepath.Join(dir, "more"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"config":      "Include more/*.conf\nHost kali kali-vm # Host fake\n  HostName 10.0.0.5\nHost *.lab !x web?\nhost=cloud\n# Host old\nHost *\n  ForwardAgent yes\nInclude config\n",
		"more/a.conf": "Host \"jump\"\nHost -oProxyCommand=x\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := names(dir, "config", 0); !slices.Equal(got, []string{"jump", "kali", "kali-vm", "cloud"}) {
		t.Errorf("%q", got)
	}
}

func TestTheRunnerFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := programIn(dir, "amd64"); err == nil || !strings.Contains(err.Error(), "scripts/runners.sh") {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rogue-linux-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := programIn(dir, "amd64")
	if err != nil || p.SHA256 != "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" {
		t.Errorf("%+v, %v", p, err)
	}
	if got := StopCommand(Host{Name: "kali", User: "me"}); got != "ssh me@kali /opt/rogue/rogue runner stop --all" {
		t.Error(got)
	}
}
