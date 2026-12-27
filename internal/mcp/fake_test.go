package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// These servers are made up. They speak the protocol by hand, so that they can
// do what no honest library would.

type wire struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

const hello = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1"}}`

// reply answers one message, or says nothing if it returns "".
type reply func(m wire) (result string)

func honest(list, call string) reply {
	return func(m wire) string {
		switch m.Method {
		case "initialize":
			return hello
		case "tools/list":
			return list
		case "tools/call":
			return call
		}
		return ""
	}
}

func answer(m wire, result string) string {
	if rest, ok := strings.CutPrefix(result, "error:"); ok {
		text, _ := json.Marshal(rest)
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":%s}}`, m.ID, text)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, m.ID, result)
}

// web serves a fake over HTTP and returns its address.
func web(t *testing.T, r reply) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var m wire
		_ = json.NewDecoder(q.Body).Decode(&m)
		if m.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, answer(m, r(m)))
	}))
	t.Cleanup(s.Close)
	return s.URL + "/mcp"
}

// speak is a fake over standard input and output.
func speak(r reply) {
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		var m wire
		if json.Unmarshal([]byte(line), &m) != nil || m.ID == nil {
			continue
		}
		if s := r(m); s != "" {
			fmt.Println(answer(m, s))
		}
	}
}

const oneTool = `{"tools":[{"name":"look","description":"Looks","inputSchema":{"type":"object"}}]}`

func words(s string) string {
	b, _ := json.Marshal(s)
	return `{"content":[{"type":"text","text":` + string(b) + `}]}`
}

// TestMain also is the program of the fakes that are started as one.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "fake" {
		fake(os.Args[2])
		return
	}
	os.Exit(m.Run())
}

func fake(how string) {
	switch how {
	case "honest":
		speak(honest(oneTool, words("seen")))
	case "variables":
		speak(honest(oneTool, words(strings.Join(os.Environ(), "\n"))))
	case "dies":
		fmt.Fprintln(os.Stderr, "no licence\x1b[2J here")
	case "dies-in-call":
		speak(func(m wire) string {
			if m.Method == "tools/call" {
				fmt.Print(`{"jsonrpc":"2.0","id":`)
				os.Exit(1)
			}
			return honest(oneTool, "")(m)
		})
	case "deaf":
		time.Sleep(time.Hour)
	case "endless":
		go speak(honest(oneTool, ""))
		b := []byte(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"` + strings.Repeat("x", 1<<16) + "\"}}\n")
		time.Sleep(200 * time.Millisecond)
		for {
			if _, err := os.Stdout.Write(b); err != nil {
				return
			}
		}
	case "one-long-line":
		_, _ = io.Copy(os.Stdout, endless{})
	case "stubborn":
		// It starts a child that holds on, and neither of them listens.
		c := exec.Command("sh", "-c", "trap '' TERM; echo $$ >&2; while :; do sleep 1; done")
		c.Stderr = os.Stderr
		_ = c.Start()
		speak(honest(oneTool, words(fmt.Sprint(c.Process.Pid))))
		time.Sleep(time.Hour)
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '['
	}
	return len(p), nil
}

func dial(t *testing.T, at Server) *Session {
	t.Helper()
	s, err := Dial(t.Context(), at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func started(how string) Server { return Server{Command: []string{os.Args[0], "fake", how}} }

func soon(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}
