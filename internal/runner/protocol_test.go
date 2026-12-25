package runner

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

func bash(script string) Start {
	return Start{Argv: []string{"bash", "--noprofile", "--norc", "-c", script}, Unprotected: true, TimeLimit: 20 * time.Second}
}

func TestHostileStartsAreRefused(t *testing.T) {
	good := bash("true")
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Start){
		"no command":       func(s *Start) { s.Argv = nil },
		"a path":           func(s *Start) { s.Argv[0] = "/bin/bash" },
		"a path up":        func(s *Start) { s.Argv[0] = "../bin/bash" },
		"no time limit":    func(s *Start) { s.TimeLimit = 0 },
		"a negative limit": func(s *Start) { s.TimeLimit = -1 },
		"a long limit":     func(s *Start) { s.TimeLimit = 48 * time.Hour },
		"a null byte":      func(s *Start) { s.Argv = append(s.Argv, "a\x00b") },
		"a file elsewhere": func(s *Start) { s.Files = map[string][]byte{"../x": nil} },
		"a settings file":  func(s *Start) { s.Files = map[string][]byte{".curlrc": nil} },
		"PATH":             func(s *Start) { s.Env = map[string]string{"PATH": "/tmp"} },
		"preload":          func(s *Start) { s.Env = map[string]string{"LD_PRELOAD": "x"} },
		"startup file":     func(s *Start) { s.Env = map[string]string{"BASH_ENV": "x"} },
		"odd variable":     func(s *Start) { s.Env = map[string]string{"a=b": "x"} },
	} {
		st := bash("true")
		change(&st)
		if err := st.check(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if (*Start)(nil).check() == nil {
		t.Error("nothing at all was accepted")
	}
}

// idle is a runner that has no folder to find tools in, so it can start nothing.
func idle(t *testing.T, in string, out io.Writer) *server {
	root := filepath.Join(t.TempDir(), "r")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return &server{link: newLink(strings.NewReader(in), out), root: root, nobody: true, limit: 1000}
}

const hello = `{"type":"hello","version":1}` + "\n"

func TestHostileMessagesEndTheConnection(t *testing.T) {
	for name, text := range map[string]string{
		"not JSON":        hello + "hi\n",
		"unknown field":   hello + `{"type":"status","x":1}` + "\n",
		"two objects":     hello + `{"type":"status"}{"type":"status"}` + "\n",
		"a path as ID":    hello + `{"type":"delete","action":"../../etc"}` + "\n",
		"no hello":        `{"type":"status"}` + "\n",
		"another version": `{"type":"hello","version":2}` + "\n",
		"no version":      `{"type":"hello"}` + "\n",
		"cut off":         hello + `{"type":"sta`,
		"endless line":    hello + strings.Repeat("a", maxMessage+1<<20),
	} {
		if err := idle(t, text, io.Discard).serve(); err == nil {
			t.Errorf("%s: the runner carried on", name)
		}
	}
}

func TestAnswersWithoutTools(t *testing.T) {
	var out bytes.Buffer
	s := idle(t, hello+
		`{"type":"start","action":"a","start":{"argv":["nmap"],"time_limit":1000}}`+"\n"+
		`{"type":"start","action":"b","start":{"argv":["nmap"],"time_limit":1000,"unprotected":true}}`+"\n"+
		`{"type":"start","action":"d","start":{"argv":["nmap"],"time_limit":1000,"unprotected":true,"ends_at":"2020-01-01T00:00:00Z"}}`+"\n"+
		`{"type":"cancel","action":"c"}`+"\n"+`{"type":"fetch","action":"c","stream":"stdout"}`+"\n"+
		`{"type":"nonsense"}`+"\n", &out)
	if err := s.serve(); err != nil {
		t.Fatal(err)
	}
	var codes []string
	l := newLink(&out, nil)
	for {
		m, err := l.receive()
		if err != nil {
			break
		}
		codes = append(codes, m.Type+":"+m.Code)
	}
	if got := strings.Join(codes, " "); got != "hello: error:no_gateway error:no_tool error:too_late error:unknown_action error:unknown_action error:unknown" {
		t.Error(got)
	}
	if _, err := os.Stat(s.root); err == nil {
		t.Error("the runner left its folder behind")
	}
}

// These numbers decide what may be killed, so they are checked without killing
// anything.
func TestOnlyToolUsersMayBeSignalled(t *testing.T) {
	for uid, want := range map[uint32]bool{0: false, 501: false, 1000: false, 65534: false, 4294967294: false, firstUID - 1: false, firstUID: true, lastUID: true, lastUID + 1: false} {
		if toolUser(uid) != want {
			t.Errorf("%d: %v", uid, !want)
		}
	}
	if toolUser(uint32(os.Getuid())) {
		t.Error("the person running this counts as a tool")
	}
	for pid, want := range map[int]bool{-5: false, 0: false, 1: false, 2: true} {
		if group, ok := groupOf(pid); ok != want || ok && group != -pid {
			t.Errorf("group of %d: %d, %v", pid, group, ok)
		}
	}
	for range 100 {
		if uid, err := randomUID(); err != nil || !toolUser(uid) || !toolUser(uid+1_000_000) {
			t.Fatalf("%d, %v", uid, err)
		}
	}
}

func FuzzMessage(f *testing.F) {
	f.Add([]byte(`{"type":"start","action":"a","start":{"argv":["x"],"unprotected":true,"time_limit":1}}` + "\n"))
	f.Add([]byte(`{"type":"fetch","action":"a","stream":"stdout","position":-1}` + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s := idle(t, hello+string(b), io.Discard)
		_ = s.serve()
		if left, _ := os.ReadDir(filepath.Dir(s.root)); len(left) != 0 {
			t.Errorf("left behind: %v", left)
		}
	})
}
