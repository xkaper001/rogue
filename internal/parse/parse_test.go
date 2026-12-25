package parse

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/xkaper001/rogue/internal/casefile"
)

var ctx = context.Background()

const nmapHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV" start="1798173673" version="7.993">
`

const nmapHostXML = `<host starttime="1798173673" endtime="1798173789"><status state="up" reason="syn-ack"/>
<address addr="10.0.0.5" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/>
<ports><extraports state="closed" count="997"/>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="Apache&#x202e; httpd" version="2.4.41"/></port>
<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
<port protocol="udp" portid="53"><state state="open|filtered"/></port>
<port protocol="tcp" portid="99999"><state state="open"/></port>
</ports></host>
`

const nmapEnd = `<runstats><finished time="1798173789" exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>`

func TestNmap(t *testing.T) {
	f := Read(ctx, Nmap, strings.NewReader(nmapHead+nmapHostXML+`<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host>`+nmapEnd), Hint{})
	if f.Incomplete || len(f.Services) != 3 || len(f.Assets) != 1 || f.Assets[0].Value != "10.0.0.5" || f.SeenAt.Unix() != 1798173789 {
		t.Fatalf("%+v", f)
	}
	want := casefile.ServiceSeen{Host: "10.0.0.5", Port: 80, Protocol: "tcp", State: casefile.PortOpen, Product: "Apache httpd", Version: "2.4.41"}
	if f.Services[0] != want {
		t.Errorf("%+v", f.Services[0])
	}
	if f.Services[2].State != casefile.PortOpenFiltered || f.Services[1].Product != "ssh" {
		t.Errorf("%+v", f.Services[1:])
	}
	// Stopped by a time limit: finished hosts count, the rest does not.
	f = Read(ctx, Nmap, strings.NewReader(nmapHead+nmapHostXML+`<host><status state="up"/><address addr="10.0`), Hint{})
	if !f.Incomplete || len(f.Services) != 3 {
		t.Errorf("%+v", f)
	}
	// A character that XML does not allow.
	f = Read(ctx, Nmap, strings.NewReader(nmapHead+strings.Replace(nmapHostXML, "&#x202e;", "&#x1b;", 1)+nmapEnd), Hint{})
	if !f.Incomplete || len(f.Services) != 0 {
		t.Errorf("%+v", f)
	}
	// -Pn calls every host up, which proves nothing.
	f = Read(ctx, Nmap, strings.NewReader(nmapHead+`<host><status state="up" reason="user-set"/><address addr="10.0.0.7" addrtype="ipv4"/></host>`+nmapEnd), Hint{})
	if f.Incomplete || len(f.Assets) != 0 {
		t.Errorf("%+v", f)
	}
}

func TestNmapWithItsOwnDocumentTypeIsRejected(t *testing.T) {
	for _, doctype := range []string{
		`<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>`,
		`<!DOCTYPE nmaprun SYSTEM "http://192.0.2.1/x.dtd">`,
		`<!DOCTYPE nmaprun [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>`,
		`<!DOCTYPE nmaprun PUBLIC "a" "b">`,
	} {
		f := Read(ctx, Nmap, strings.NewReader(strings.Replace(nmapHead, "<!DOCTYPE nmaprun>", doctype, 1)+nmapHostXML+nmapEnd), Hint{})
		if !f.Incomplete || len(f.Services)+len(f.Assets) != 0 {
			t.Errorf("%s: %+v", doctype, f)
		}
	}
}

func TestWebTools(t *testing.T) {
	f := Read(ctx, FFUF, strings.NewReader(`{"input":{"FUZZ":"YQ=="},"status":301,"length":18,"redirectlocation":"/x/","url":"http://user:pw@10.0.0.5:80/x"}`+"\n\n"+`{"status":200,"length":1,"url":"https://10.0.0.5:8443/y"}`+"\n"), Hint{})
	if f.Incomplete || len(f.Pages) != 2 || f.Pages[0].Site != "http://10.0.0.5" || f.Pages[0].URL != "http://10.0.0.5:80/x" || f.Pages[0].Redirect != "/x/" || f.Pages[1].Site != "https://10.0.0.5:8443" {
		t.Errorf("ffuf: %+v", f)
	}
	f = Read(ctx, Nuclei, strings.NewReader(`{"template-id":"x-1","info":{"name":"Old Apache","severity":"critical"},"host":"10.0.0.5","matched-at":"http://10.0.0.5/a"}`+"\nnot json\n"), Hint{})
	if !f.Incomplete || len(f.Leads) != 1 || f.Leads[0].Severity != "high" || f.Leads[0].Site != "http://10.0.0.5" || f.Leads[0].Title != "Old Apache (x-1) at http://10.0.0.5/a" {
		t.Errorf("nuclei: %+v", f)
	}
	f = Read(ctx, Gobuster, strings.NewReader("===\nGobuster v3.8\n[+] Url:            http://10.0.0.5/app\n[+] Threads: 10\n===\n/admin                (Status: 301) [Size: 312] [--> http://10.0.0.5/app/admin/]\n/x (Status: 200) [Size: 5]\nProgress: 5 / 5\n"), Hint{})
	if f.Incomplete || len(f.Pages) != 2 || f.Pages[0].URL != "http://10.0.0.5/app/admin" || f.Pages[0].Size != 312 || f.Pages[0].Redirect != "http://10.0.0.5/app/admin/" {
		t.Errorf("gobuster: %+v", f)
	}
	f = Read(ctx, Page, strings.NewReader("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 302 Found\r\nLocation: https://other.test/\r\n\r\n<html><title>\n Sign <b>in\u202e\n</title>"), Hint{URL: "http://app.test/x"})
	if f.Incomplete || len(f.Pages) != 1 || f.Pages[0].Status != 302 || f.Pages[0].Redirect != "https://other.test/" || f.Pages[0].Title != "Sign <b>in" {
		t.Errorf("page: %+v", f)
	}
	f = Read(ctx, WhatWeb, strings.NewReader(`[
{"target":"http://10.0.0.5","http_status":200,"plugins":{"Title":{"string":["Home"]},"HTTPServer":{"string":["nginx/1.18"]},"WordPress":{"version":["5.1"]},"IP":{"string":["10.0.0.5"]}}},
{}]`), Hint{})
	if f.Incomplete || len(f.Pages) != 1 || f.Pages[0].Title != "Home" || strings.Join(f.Pages[0].Technologies, ",") != "HTTPServer nginx/1.18,WordPress 5.1" {
		t.Errorf("whatweb: %+v", f)
	}
}

func TestDig(t *testing.T) {
	f := Read(ctx, Dig, strings.NewReader(";; ->>HEADER<<- opcode: QUERY, status: NOERROR\n\n;; ANSWER SECTION:\napp.test.\t300\tIN\tCNAME\tcdn.test.\ncdn.test.\t60\tIN\tA\t203.0.113.5\ncdn.test. 60 IN AAAA 2001:db8::5\n"), Hint{Name: "app.test"})
	if f.Incomplete || len(f.Addresses) != 2 || f.Addresses[0] != (casefile.AddressSeen{Name: "app.test", Address: "203.0.113.5"}) {
		t.Errorf("%+v", f)
	}
}

func TestSniffLooksAtTheContent(t *testing.T) {
	for text, want := range map[string]Format{
		nmapHead + nmapEnd:              Nmap,
		`{"template-id":"x","info":{}}`: Nuclei,
		`{"input":{},"status":200,"redirectlocation":"","url":"http://a.test/"}`:                                                                 FFUF,
		`{"commandline":"ffuf -u http://a.test/FUZZ","results":[{"status":200,"url":"http://a.test/x"},{"status":200,"url":"http://a.test/y"}]}`: FFUF,
		"Gobuster v3.8\n[+] Url: http://a.test\n/x (Status: 200) [Size: 5]\n":                                                                    Gobuster,
		"hello": "", "": "", "<html>": "", `{"a":1}`: "", "PK\x03\x04": "",
	} {
		got, b, err := Sniff([]byte(text))
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%.40q: %q, %v", text, got, err)
		}
		if strings.Contains(text, "commandline") {
			if f := Read(ctx, got, bytes.NewReader(b), Hint{}); len(f.Pages) != 2 || f.Incomplete {
				t.Errorf("%+v", f)
			}
		}
	}
}

type endless struct{ line []byte }

func (e endless) Read(b []byte) (int, error) {
	return copy(b, bytes.Repeat(e.line, len(b)/len(e.line)+1)), nil
}

func TestLimits(t *testing.T) {
	start := time.Now()
	one := `{"status":200,"url":"http://10.0.0.5/x"}` + "\n"
	for name, r := range map[string]io.Reader{"many lines": endless{[]byte(one)}, "one long line": endless{[]byte("a")}} {
		if f := Read(ctx, FFUF, r, Hint{}); !f.Incomplete || f.Problem == "" || len(f.Pages) > maxItems {
			t.Errorf("%s: %d pages, %q", name, len(f.Pages), f.Problem)
		}
	}
	if took := time.Since(start); took > 40*time.Second {
		t.Errorf("took %v", took)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if f := Read(done, FFUF, strings.NewReader(one), Hint{}); !f.Incomplete {
		t.Error("a cancelled read looks complete")
	}
	if f := Read(ctx, "x", strings.NewReader(one), Hint{}); !f.Incomplete {
		t.Error("an unknown format looks complete")
	}
}

func FuzzRead(f *testing.F) {
	all := []Format{Nmap, FFUF, Nuclei, Gobuster, Dig, Page, WhatWeb}
	for i, s := range []string{
		nmapHead + nmapHostXML + nmapEnd, `{"status":200,"url":"http://10.0.0.5/x"}`, `{"template-id":"x","info":{"name":"n"}}`,
		"[+] Url: http://a.test\n/x (Status: 200) [Size: 5]", "a. 1 IN A 10.0.0.5", "HTTP/1.1 200 OK\r\n\r\n<title>x</title>", `[{"target":"http://a.test","plugins":{"X":{"version":["1"]}}}]`,
	} {
		f.Add(i, []byte(s))
	}
	f.Fuzz(func(t *testing.T, which int, b []byte) {
		facts := Read(ctx, all[uint(which)%uint(len(all))], bytes.NewReader(b), Hint{Name: "a.test", URL: "http://a.test/"})
		if facts.Problem == "Rogue could not read this output" {
			t.Error("a parser crashed")
		}
		facts.Change(func(s string) string {
			if strings.ContainsFunc(s, unicode.IsControl) {
				t.Errorf("control characters in %q", s)
			}
			return s
		})
		_, _, _ = Sniff(b)
		_ = fmt.Sprint(facts)
	})
}
