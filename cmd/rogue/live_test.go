package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ownAddress is this computer's address on its network. Inside the gateway,
// 127.0.0.1 would be the tool's own private network.
func ownAddress(t *testing.T) string {
	t.Helper()
	all, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			return p.Addr().String()
		}
	}
	t.Fatal("this computer has no network address")
	return ""
}

// TestLiveRogueRun runs the real program against a web server in this test. It
// starts real tools through sudo, so it runs only on the machines that check
// every push.
func TestLiveRogueRun(t *testing.T) {
	if os.Getenv("ROGUE_LIVE_TESTS") == "" || os.Getenv("CI") != "true" {
		t.Skip("starts real programs as other users, so it runs only in CI")
	}
	bin := filepath.Join(t.TempDir(), "rogue")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Setenv("ROGUE_WORKSPACES", t.TempDir())
	hit := make(chan string, 100)
	me := ownAddress(t)
	listener, err := net.Listen("tcp", me+":0")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- r.URL.Path
		if r.URL.Path == "/slow" {
			_, _ = fmt.Fprintln(w, "started")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		_, _ = fmt.Fprint(w, "<title>Practice target</title>")
	}))
	_ = srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	start := func(args ...string) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, bin, args...)
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd, &out, &errs
	}
	rogue := func(ok bool, args ...string) string {
		t.Helper()
		cmd, out, errs := start(args...)
		if err := cmd.Wait(); (err == nil) != ok {
			t.Fatalf("rogue %s: %v\n%s\n%s", strings.Join(args, " "), err, out, errs)
		}
		return out.String()
	}
	rogue(true, "new", "practice", "--permission", "own_lab", "--target", me, "--never", "10.0.0.10", "--without-gateway")

	out := rogue(true, "run", "practice", "page_check", srv.URL+"/", "--json")
	var r Result
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Found == nil || len(r.Found.Pages) != 1 || r.Found.Pages[0].Title != "Practice target" || r.Enforced != (runtime.GOOS == "linux") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := <-hit; got != "/" {
		t.Errorf("asked for %s", got)
	}

	rogue(false, "run", "practice", "page_check", "http://10.0.0.10/")

	// Ctrl-C while a tool waits for an answer.
	cmd, stdout, stderr := start("run", "practice", "command", "curl -sN "+srv.URL+"/slow")
	select {
	case <-hit:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("the tool never started\n%s", stderr)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil || !strings.Contains(stderr.String(), "cancelled") {
		t.Errorf("%v\n%s\n%s", err, stdout, stderr)
	}
	if out := rogue(true, "open", "practice"); !strings.Contains(out, "cancelled: curl") {
		t.Error(out)
	}
	if out := rogue(true, "inventory"); !strings.Contains(out, "curl") {
		t.Error(out)
	}
}
