package main

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestHelpHasNoColoursInAPipe(t *testing.T) {
	s := newShell(t)
	for _, force := range []string{"", "1"} {
		t.Setenv("CLICOLOR_FORCE", force)
		t.Setenv("TTY_FORCE", force)
		for _, args := range [][]string{{"--help"}, {"run", "--help"}, {"help", "vpn"}, {"completion", "bash"}, {"--version"}, {}} {
			out, errs := s.must(nil, args...)
			if out == "" || strings.Contains(out+errs, "\x1b") {
				t.Errorf("rogue %v wrote %q %q", args, out, errs)
			}
		}
	}
	out, _ := s.must(nil, "--help")
	has(t, out, "import <workspace> <file>", "Add the results of a scan made elsewhere", "--json", "completion")
	for _, word := range []string{"runner", "sandbox", "Generates manpages"} {
		if strings.Contains(out, word) {
			t.Errorf("%q is hidden, but the help has it:\n%s", word, out)
		}
	}
	version, _ := s.must(nil, "version")
	if flag, _ := s.must(nil, "--version"); flag != version {
		t.Errorf("--version says %q and version says %q", flag, version)
	}
}

func TestErrorsAreShownOnceAndSafely(t *testing.T) {
	s := newShell(t)
	_, errs, err := s.rogue(nil, "run", "acme", "no\x1b[2Jsuch", "10.0.0.5")
	if err == nil || strings.Count(errs, "rogue: ") != 1 || strings.Contains(errs, "\x1b") || !strings.Contains(errs, `\u001b[2J`) || strings.Contains(errs, "Try --help") {
		t.Errorf("%v\n%q", err, errs)
	}
	_, errs, err = s.rogue(nil, "open", "--no\x1b[2J")
	if err == nil || strings.Contains(errs, "\x1b") || !strings.Contains(errs, "Try --help") {
		t.Errorf("%v\n%q", err, errs)
	}
	if _, errs, err = s.rogue(nil, "runner", "stop"); err == nil || errs != "rogue: this stops the tools of every workspace, so say: rogue runner stop --all\n" {
		t.Errorf("%v\n%q", err, errs)
	}
}

// What Rogue starts itself never passes through fang.
func TestTheRunnerStaysHidden(t *testing.T) {
	root := (&app{}).command()
	run, _, err := root.Find([]string{"runner"})
	if err != nil || !run.Hidden {
		t.Fatalf("runner: %v", err)
	}
	var names []string
	for _, c := range run.Commands() {
		names = append(names, c.Name())
		if !c.Hidden && c.Name() != "stop" {
			t.Errorf("runner %s is not hidden", c.Name())
		}
	}
	if got := strings.Join(names, " "); got != "connect names proxy sandbox start stay stop watch" {
		t.Errorf("the runner has %s", got)
	}
}

func TestKeepErrorsReachesEveryCommand(t *testing.T) {
	want := errors.New("no")
	root := &cobra.Command{Use: "a"}
	root.AddCommand(&cobra.Command{Use: "b", RunE: func(*cobra.Command, []string) error { return want }})
	var got error
	keepErrors(root, &got)
	root.SetArgs([]string{"b"})
	if err := root.Execute(); err != nil || !errors.Is(got, want) {
		t.Errorf("%v, %v", err, got)
	}
}

// In a real terminal the help has colours, except with NO_COLOR.
func TestHelpInATerminal(t *testing.T) {
	bin := buildRogue(t)
	raw := func(args ...string) string {
		s := openTerminal(t, bin, args...)
		_ = s.cmd.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.out.String()
	}
	t.Setenv("NO_COLOR", "")
	if out := raw("--help"); !strings.Contains(out, "\x1b[") || !strings.Contains(codes.ReplaceAllString(out, ""), "USAGE") {
		t.Errorf("no colours:\n%q", out)
	}
	if out := raw("graph", "nosuch"); !strings.Contains(codes.ReplaceAllString(out, ""), "ERROR") {
		t.Errorf("the error is not drawn:\n%q", out)
	}
	t.Setenv("NO_COLOR", "yes")
	for _, args := range [][]string{{"--help"}, {"graph", "nosuch"}} {
		if out := raw(args...); strings.Contains(out, "\x1b[1") || strings.Contains(out, "\x1b[3") || strings.Contains(out, "\x1b[4") {
			t.Errorf("NO_COLOR, and still %q", out)
		}
	}
	var exit *exec.ExitError
	if err := exec.Command(bin, "graph", "nosuch").Run(); !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("an error ends with %v", err)
	}
}
