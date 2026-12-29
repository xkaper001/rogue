package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode"
)

func linesOf(lines []LaidLine) string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.String()
	}
	return strings.Join(out, "\n")
}

// squash leaves out the space, which is all that a layout may change.
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}

const nmapXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan -->
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.5" start="1"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><extraports state="closed" count="998">
</extraports><port protocol="tcp" portid="80"><state state="open"/><script id="http-title" output="a &lt;b&gt;&#xa;  c"><elem key="title">Home  page </elem><elem/></script></port></ports></host></nmaprun>
`

func TestLayOut(t *testing.T) {
	for name, x := range map[string]struct{ from, want string }{
		"nmap": {nmapXML, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan -->
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.5" start="1">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <extraports state="closed" count="998">
      </extraports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <script id="http-title" output="a &lt;b&gt;&#xa;  c">
          <elem key="title">Home  page </elem>
          <elem/>
        </script>
      </port>
    </ports>
  </host>
</nmaprun>`},
		"values stay as they are written": {"<a b='1 > 0'  c = \"x\ty\"><d>&lt;</d><d><![CDATA[<]]></d><d> </d><d></d>two\n   words<e/> more </a>", `<a b='1 > 0' c="x    y">
  <d>&lt;</d>
  <d><![CDATA[<]]></d>
  <d> </d>
  <d></d>
  two
     words
  <e/>
  more
</a>`},
		"text on many lines":               {"<a>\r\n  one\r\n    two\r\n</a>", "<a>\n    one\n      two\n</a>"},
		"another encoding by name":         {`<?xml version="1.0" encoding="iso-8859-1"?><a><b/></a>`, "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n<a>\n  <b/>\n</a>"},
		"a document type that nobody uses": {`<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a><b/></a>`, "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>\n<a>\n  <b/>\n</a>"},
		"json": {`{"b":1,"a":[1,-2.50e+400,{"x":null}],"b":"\u202e \" }","n":12345678901234567890123,"e":{},"f":[ ]}`, `{
  "b": 1,
  "a": [
    1,
    -2.50e+400,
    {
      "x": null
    }
  ],
  "b": "\u202e \" }",
  "n": 12345678901234567890123,
  "e": {},
  "f": []
}`},
		"json lines":               {"{\"a\":1}\n\n[true, false]\r\n{}\n", "{\n  \"a\": 1\n}\n[\n  true,\n  false\n]\n{}"},
		"hidden characters":        {"[\"a\u202eb\u200b\"]", "[\n  \"a\\u202eb\\u200b\"\n]"},
		"hidden characters in xml": {"<a b=\"\u2066\"><c>\u202e</c></a>", "<a b=\"\\u2066\">\n  <c>\\u202e</c>\n</a>"},
	} {
		got := layOut(x.from)
		if s := linesOf(got); s != x.want {
			t.Errorf("%s:\n%s\nnot\n%s", name, s, x.want)
		}
		for _, l := range got {
			end := 0
			for _, p := range l.Parts {
				if p.End <= end || p.End > len(l.Text) {
					t.Errorf("%s: a part ends at %d after %d in %q", name, p.End, end, l.Text)
				}
				end = p.End
			}
			if end != len(l.Text) {
				t.Errorf("%s: the parts of %q end at %d", name, l.Text, end)
			}
		}
	}
}

func TestTwoOriginalsNeverLookTheSame(t *testing.T) {
	seen := map[string]string{}
	for _, s := range []string{
		`<a><b>&lt;</b></a>`, `<a><b>&#60;</b></a>`, `<a><b><![CDATA[<]]></b></a>`, `<a><b>&amp;lt;</b></a>`, `<a><b x="&quot;"/></a>`, `<a><b x='"'/></a>`,
		`[1.0]`, `[1]`, `[1e0]`, `["1"]`, `["\u0061"]`, `["a"]`, `{"a":1,"a":2}`, `{"a":2,"a":1}`, `{"a":2}`,
	} {
		got := linesOf(layOut(s))
		if got == "" || seen[got] != "" {
			t.Errorf("%q and %q look like %q", s, seen[got], got)
		}
		seen[got] = s
	}
}

func TestWhatIsNotLaidOut(t *testing.T) {
	deep := func(open, end string, n int) string { return strings.Repeat(open, n) + strings.Repeat(end, n) }
	for name, s := range map[string]string{
		"nothing": " \n", "text": "80/tcp open http", "a number": "12", "a string": `"a"`, "two roots": "<a/><b/>", "text outside": "<a><b/></a> done", "text before": "done <a><b/></a>",
		"a cut document": nmapXML[:len(nmapXML)/2], "a cut end": strings.TrimSpace(nmapXML)[:len(nmapXML)-8], "cut json": `{"a":[1,2`, "json and more": "{\"a\":1}\nthe end", "a value on a line": "{\"a\":1}\n2",
		"an entity": `<!DOCTYPE a [<!ENTITY x "boom">]><a><b>&x;</b></a>`, "an outside entity": `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>`,
		"many laughs": `<!DOCTYPE a [<!ENTITY a "ha"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><a>&c;</a>`,
		"html":        "<!doctype html><p>one<br>two", "wrong end": "<a><b></a></b>", "a control character": "<a><b>\x1b[2J</b></a>", "bad text": "[\"\xff\"]",
		"deep xml": deep("<a>", "</a>", 100), "very deep xml": deep("<a>", "</a>", 300_000), "deep json": deep("[", "]", 100), "very deep json": deep("[", "]", 1_000_000), "deep and cut": strings.Repeat("[{\"a\":", 500_000),
		"many lines": "[" + strings.Repeat("1,", maxReaderLines) + "1]", "many elements": "<a>" + strings.Repeat("<b/>", 900_000) + "</a>", "a long line": `["` + strings.Repeat("x", maxLaid) + `"]`,
		"a long attribute": `<a><b c="` + strings.Repeat("x", maxLaid) + `"/></a>`, "many attributes": "<a" + strings.Repeat(` b="c"`, 600_000) + "><d/></a>",
		"laid out already": "{\n  \"a\": 1\n}\n",
	} {
		start := time.Now()
		if got := layOut(s); got != nil {
			t.Errorf("%s: %d lines", name, len(got))
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
	if got := layOut(deep("[", "]", maxDepth)); len(got) != 2*maxDepth-1 {
		t.Errorf("as deep as allowed: %d lines", len(got))
	}
}

// A layout may only move things. That holds for every text, so it is tried with
// many that nobody thought of.
func FuzzLayOut(f *testing.F) {
	f.Add(nmapXML)
	f.Add(`{"a":[1,{"b":"\\\""}],"a":{}}`)
	f.Add("{}\n[1]\n[\"\u202e\"]")
	f.Add("<a><![CDATA[ x\n y ]]>z<!-- c\n --></a>")
	f.Fuzz(func(t *testing.T, s string) {
		s = strings.ReplaceAll(s, "\r", "")
		lines := layOut(s)
		if lines == nil {
			return
		}
		got := linesOf(lines)
		if want := visible(squash(s)); squash(got) != want {
			t.Errorf("%q became %q", s, got)
		}
		if strings.ContainsFunc(strings.ReplaceAll(got, "\n", ""), hidden) {
			t.Errorf("something hidden is left in %q", got)
		}
		if json.Valid([]byte(s)) && !strings.ContainsFunc(s, hidden) && !json.Valid([]byte(got)) {
			t.Errorf("%q is no JSON any more", got)
		}
	})
}

// A credential is hidden before anything is moved. If moving things would put one
// together that was broken up before, the original is shown instead.
func TestALayoutThatShowsACredentialIsDropped(t *testing.T) {
	secret := "Zebra" + `", "x`
	holds := func(s string) bool { return strings.Contains(s, secret) }
	lines := []LaidLine{{Text: `<a b="Zebra", "x">`}}
	if safely(lines, holds) != nil {
		t.Error("it is still there")
	}
	if safely(lines, func(string) bool { return false }) == nil {
		t.Error("nothing was wrong with it")
	}
	if safely(nil, nil) != nil {
		t.Error("nothing became something")
	}
}

func BenchmarkLayOut(b *testing.B) {
	var s strings.Builder
	s.WriteString("[")
	for i := range 40_000 {
		fmt.Fprintf(&s, `{"n":%d},`, i)
	}
	text := strings.TrimSuffix(s.String(), ",") + "]"
	for b.Loop() {
		layOut(text)
	}
}
