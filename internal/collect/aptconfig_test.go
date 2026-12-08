package collect

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

func TestAptSourcesConfigured(t *testing.T) {
	deb := []model.AptSource{
		{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm", "bookworm-updates"}, Components: []string{"main"}},
		{File: "/etc/apt/sources.list.d/debian.sources", Types: []string{"deb"}, Suites: []string{"bookworm-security"}, Components: []string{"main"}},
	}
	r, _ := collectApt(t, "debian-12")
	if !reflect.DeepEqual(r.sources, deb) {
		t.Errorf("debian-12:\n%+v\nwant\n%+v", r.sources, deb)
	}
	all := []string{"main", "universe", "restricted", "multiverse"}
	ubuntu := []model.AptSource{
		{File: "/etc/apt/sources.list.d/ubuntu.sources", Types: []string{"deb"}, Suites: []string{"noble", "noble-updates", "noble-backports"}, Components: all},
		{File: "/etc/apt/sources.list.d/ubuntu.sources", Types: []string{"deb"}, Suites: []string{"noble-security"}, Components: all},
	}
	r, _ = collectApt(t, "ubuntu-24.04")
	if !reflect.DeepEqual(r.sources, ubuntu) {
		t.Errorf("ubuntu-24.04:\n%+v\nwant\n%+v", r.sources, ubuntu)
	}
}

func TestReadAptSources(t *testing.T) {
	const secret = "s3cr3t-T0KEN"
	fsys := fstest.MapFS{
		"etc/apt/sources.list": {Data: []byte(`# deb http://deb.debian.org/debian bookworm main
deb http://deb.debian.org/debian bookworm main contrib # trailing comment
deb [ arch=amd64 signed-by=/usr/share/keyrings/x.gpg ] https://user:` + secret + `@repo.example.test/debian bookworm-security main
deb [arch=amd64] https://repo.example.test/` + secret + `/apt stable main
deb-src http://deb.debian.org/debian bookworm main
deb http://only-a-uri.example.test
rpm http://not-apt.example.test x y
deb [ unterminated http://x.example.test bookworm main
`)},
		"etc/apt/sources.list.d/a.sources": {Data: []byte(`Types: deb deb-src
URIs: https://user:` + secret + `@vendor.example.test/
Suites: stable
Components: main

# disabled
Enabled: no
Types: deb
URIs: http://old.example.test/
Suites: oldstable
Components: main
`)},
		"etc/apt/sources.list.d/broken.sources": {Data: []byte("Types deb\n")},
		"etc/apt/sources.list.d/notes.txt":      {Data: []byte("deb http://ignored.example.test x main\n")},
		"etc/apt/sources.list.d/zz.list.save":   {Data: []byte("deb http://ignored.example.test x main\n")},
	}
	got := ReadAptSources(fsys)
	want := []model.AptSource{
		{File: "/etc/apt/sources.list", Types: []string{"deb"}, Suites: []string{"bookworm"}, Components: []string{"main", "contrib"}},
		{File: "/etc/apt/sources.list", Types: []string{"deb"}, Suites: []string{"bookworm-security"}, Components: []string{"main"}},
		{File: "/etc/apt/sources.list", Types: []string{"deb"}, Suites: []string{"stable"}, Components: []string{"main"}},
		{File: "/etc/apt/sources.list", Types: []string{"deb-src"}, Suites: []string{"bookworm"}, Components: []string{"main"}},
		{File: "/etc/apt/sources.list.d/a.sources", Types: []string{"deb", "deb-src"}, Suites: []string{"stable"}, Components: []string{"main"}},
		{File: "/etc/apt/sources.list.d/broken.sources", Error: `parse /etc/apt/sources.list.d/broken.sources: line 1: expected "Field: value"`},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
	// URIs and options never leave the host: they can carry credentials.
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{secret, "example.test", "signed-by", "http"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("output contains %q: %s", s, raw)
		}
	}

	if got := ReadAptSources(fstest.MapFS{}); got == nil || len(got) != 0 {
		t.Errorf("no sources: %#v, want empty, not nil", got)
	}
}
