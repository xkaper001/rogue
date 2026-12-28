package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A helper that nobody waits for says nothing and fails, so that ssh and sudo take
// that for no answer.
func TestTheHelperAlone(t *testing.T) {
	bin := buildRogue(t)
	helper := filepath.Join(t.TempDir(), "rogue-askpass")
	if err := os.Symlink(bin, helper); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helper, "Password: ")
	cmd.Env = append(os.Environ(), "ROGUE_ASKPASS_SOCKET=/nowhere/ask", "ROGUE_ASKPASS_TOKEN=x")
	if out, err := cmd.CombinedOutput(); err == nil || len(out) != 0 {
		t.Errorf("%q, %v", out, err)
	}
}
