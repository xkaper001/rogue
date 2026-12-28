package providers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

func TestMain(m *testing.M) {
	keyring.MockInit() // never the real keychain
	os.Exit(m.Run())
}

func TestAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"https://API.example.com/v1/":              "https://api.example.com/v1",
		"api.example.com/v1":                       "https://api.example.com/v1",
		"http://localhost:11434/v1":                "http://localhost:11434/v1",
		"http://127.0.0.1:8080":                    "http://127.0.0.1:8080",
		"http://[::1]:8080/v1":                     "http://[::1]:8080/v1",
		"http://192.168.1.9/v1":                    "http://192.168.1.9/v1",
		"https://api.example.com/chat/completions": "https://api.example.com",
	} {
		if got, err := CleanAddress(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "http://api.example.com/v1", "http://203.0.113.5/v1", "http://localhost.example.com", "ftp://x.test",
		"https://user:pw@api.example.com", "https://api.example.com?key=1", "https://", "http://169.254.169.254/v1"} {
		if got, err := CleanAddress(in); err == nil {
			t.Errorf("%q passed as %q", in, got)
		}
	}
}

func TestKeys(t *testing.T) {
	p := Provider{KeyID: "one", KeyFrom: KeyInKeychain}
	if _, err := p.ReadKey(); err == nil {
		t.Error("a missing key was found")
	}
	if SaveKey("one", "two words") == nil || SaveKey("one", " ") == nil {
		t.Error("a bad key was saved")
	}
	if err := SaveKey("one", " made-up-key\n"); err != nil {
		t.Fatal(err)
	}
	if key, err := p.ReadKey(); key != "made-up-key" || err != nil {
		t.Errorf("%q %v", key, err)
	}
	if err := ForgetKey("one"); err != nil {
		t.Error(err)
	}
	if err := ForgetKey("one"); err != nil {
		t.Error("forgetting twice:", err)
	}
	e := Provider{KeyFrom: KeyInEnvironment, Variable: "ROGUE_TEST_KEY"}
	if _, err := e.ReadKey(); err == nil || !strings.Contains(err.Error(), "ROGUE_TEST_KEY") {
		t.Error(err)
	}
	t.Setenv("ROGUE_TEST_KEY", "from-env")
	if key, _ := e.ReadKey(); key != "from-env" {
		t.Errorf("%q", key)
	}
	if !GoodVariable("A_1") || GoodVariable("1A") || GoodVariable("A B") || GoodVariable("") {
		t.Error("variable names")
	}
}

func TestModels(t *testing.T) {
	t.Setenv("ROGUE_TEST_KEY", "made-up-key")
	answer := func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"data":[{"id":"small"},{"id":"large","context_length":200000}]}`))
	}
	var got *http.Request
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r; answer(w) }))
	defer s.Close()
	p := Provider{Address: s.URL + "/v1", KeyFrom: KeyInEnvironment, Variable: "ROGUE_TEST_KEY"}
	list, err := p.Models(context.Background())
	if err != nil || len(list) != 2 || list[0] != (Model{Name: "large", Window: 200000}) || list[1] != (Model{Name: "small"}) {
		t.Errorf("%v %v", list, err)
	}
	if got.URL.Path != "/v1/models" || got.Header.Get("Authorization") != "Bearer made-up-key" {
		t.Errorf("%v %v", got.URL, got.Header)
	}
	answer = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("bad key made-up-key"))
	}
	if _, err := p.Models(context.Background()); err == nil || strings.Contains(err.Error(), "made-up-key") || !strings.Contains(err.Error(), "did not accept the key") {
		t.Error(err)
	}
	answer = func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>")) }
	if _, err := p.Models(context.Background()); err == nil || !strings.Contains(err.Error(), "list of models") {
		t.Error(err)
	}
}

// A redirect would take the key to a server the operator never chose.
func TestRedirectsAreRefused(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	s := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer s.Close()
	_, err := Provider{Address: s.URL, KeyFrom: NoKey}.Models(context.Background())
	if err == nil || reached || !strings.Contains(err.Error(), "another address") {
		t.Errorf("%v, reached %v", err, reached)
	}
}

func TestCheckAndCost(t *testing.T) {
	p := Provider{Address: "https://api.example.com/v1", Model: "m", KeyFrom: NoKey}
	if p.Check() == nil {
		t.Error("a provider without limits passed")
	}
	p.Fill()
	if err := p.Check(); err != nil {
		t.Error(err)
	}
	if p.Local() || !(Provider{Address: "http://localhost:1/v1"}).Local() || !(Provider{Address: "http://[::1]:1"}).Local() {
		t.Error("local")
	}
	p.In, p.Out = 3, 15
	if got := p.Cost(1_000_000, 100_000); got != 4.5 {
		t.Error(got)
	}
	for _, change := range []func(*Provider){
		func(p *Provider) { p.Model = " " }, func(p *Provider) { p.In = -1 }, func(p *Provider) { p.Window = 100 },
		func(p *Provider) { p.Thinking = "lots" }, func(p *Provider) { p.KeyFrom = "" }, func(p *Provider) { p.MonthLimit = -1 },
		func(p *Provider) { p.Address = "http://api.example.com" },
	} {
		q := p
		if change(&q); q.Check() == nil {
			t.Errorf("%+v passed", q)
		}
	}
}

func TestLedger(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "home", "ai-spending.json")
	clock := func() time.Time { return now }
	var all sync.WaitGroup
	for range 4 { // four copies of Rogue
		l := &Ledger{File: file, Now: clock}
		all.Go(func() {
			for range 25 {
				if _, err := l.Add(0.5, 10); err != nil {
					t.Error(err)
				}
			}
		})
	}
	all.Wait()
	l := &Ledger{File: file, Now: clock}
	if s, err := l.Spent(); err != nil || s.Dollars != 50 || s.Tokens != 1000 {
		t.Errorf("%+v %v", s, err)
	}
	now = now.Add(2 * time.Hour)
	if s, _ := l.Spent(); s.Dollars != 0 || s.Month != "2027-01" {
		t.Errorf("a new month starts with %+v", s)
	}
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Spent(); err == nil {
		t.Error("an unreadable total counted as nothing spent")
	}
}
