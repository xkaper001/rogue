package export

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"iter"
	"testing"
)

func these(files ...File) iter.Seq2[File, error] {
	return func(yield func(File, error) bool) {
		for _, f := range files {
			if !yield(f, nil) {
				return
			}
		}
	}
}

func TestBundle(t *testing.T) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	var b bytes.Buffer
	files := []File{{Name: "report.md", Write: text("hello")}, {Name: "evidence/E-001.txt", Write: text("[hidden]"), Original: sum("secret")}, {Name: "evidence/E-002.txt", Write: text("same"), Original: sum("same")}}
	if err := Bundle(&b, now, &Manifest{Workspace: "acme\u202e", Log: "abc"}, these(files...)); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil || len(z.File) != 4 {
		t.Fatal(err)
	}
	held := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		x, _ := io.ReadAll(r)
		held[f.Name] = string(x)
		if f.Mode() != 0o600 {
			t.Error(f.Name, f.Mode())
		}
	}
	var m Manifest
	noControl(t, "the manifest", []byte(held["manifest.json"]))
	if err := json.Unmarshal([]byte(held["manifest.json"]), &m); err != nil || len(m.Files) != 3 || m.Log != "abc" {
		t.Fatalf("%+v %v", m, err)
	}
	for _, e := range m.Files {
		if e.SHA256 != sum(held[e.Name]) || e.Size != int64(len(held[e.Name])) || e.Changed != (e.Name == "evidence/E-001.txt") {
			t.Errorf("%+v", e)
		}
	}
	for _, name := range []string{"../../etc/passwd", "/etc/passwd", "evidence/../../x", `..\x`, "C:x", "a//b", "a/./b", "x\n", "manifest.json", ""} {
		if err := Bundle(io.Discard, now, &Manifest{}, these(File{Name: name, Write: text("")})); err == nil {
			t.Errorf("%q was allowed", name)
		}
	}
}
