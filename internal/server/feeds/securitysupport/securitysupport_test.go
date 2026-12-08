package securitysupport

import (
	"archive/tar"
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

const fixtures = "../../../../testdata/feeds/security-support/"

// archive builds a tar stream like salsa's repository archive.
func archive(t testing.TB, files map[string]string, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "debian-security-support-master/", Typeflag: tar.TypeDir, Mode: 0o755})
	for _, n := range names {
		body := files[n]
		if err := tw.WriteHeader(&tar.Header{Name: "debian-security-support-master/" + n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fixtureArchive(t testing.TB) []byte {
	files := map[string]string{"README": "not a list", "check-support-status.in": "#!/bin/sh"}
	for _, n := range []string{"security-support.deb12", "security-support.deb13"} {
		b, err := os.ReadFile(fixtures + n)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = string(b)
	}
	return archive(t, files, "README", "security-support.deb12", "check-support-status.in", "security-support.deb13")
}

func TestParseFixture(t *testing.T) {
	var got []store.SecuritySupport
	res, err := Parse(bytes.NewReader(fixtureArchive(t)), func(e store.SecuritySupport) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res, Result{Releases: []string{"12", "13"}, Records: 9, Dropped: 1}) {
		t.Errorf("result %+v", res)
	}
	want := []store.SecuritySupport{
		{Release: "12", Seq: 1, Pattern: "examplelib", Status: StatusLimited,
			Details: "Only suitable for trusted content; see https://bugs.debian.org/1000001"},
		{Release: "12", Seq: 2, Pattern: "exampleweb", Status: StatusEnded, LastVersion: "2.38.6-1", Ends: "2025-04-04",
			Details: "No updates will be issued, see #1000002"},
		{Release: "12", Seq: 3, Pattern: "exampled", Status: StatusEnded, LastVersion: "1:6.0.10-1", Ends: "2099-04-30",
			Details: "Support ends with the next point release"},
		// No date: the details follow the version (lxd, wolfssl on 2026-12-08).
		{Release: "12", Seq: 4, Pattern: "examplecrypt", Status: StatusEnded, LastVersion: "5.5.4-2+deb12u2",
			Details: "Crypto library difficult to support in the long term; see: https://bugs.debian.org/1000003"},
		{Release: "12", Seq: 5, Pattern: "golang-example-sqv", Status: StatusSupported, Details: "fully supported, an exception to the pattern below"},
		{Release: "12", Seq: 6, Pattern: "golang.*", Status: StatusLimited, Details: "See the release notes on static linking"},
		{Release: "12", Seq: 7, Pattern: "plainnote", Status: StatusLimited},
		// Neither version nor date (freeimage in security-support.deb11).
		{Release: "12", Seq: 8, Pattern: "noversion", Status: StatusEnded, Details: "Inactive upstream, no version or date stated"},
		{Release: "13", Seq: 1, Pattern: "exampleweb", Status: StatusEnded, LastVersion: "2.40.1-1", Ends: "2026-01-04", Details: "See #1000004"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseLine(t *testing.T) {
	for _, tc := range []struct {
		line string
		ok   bool
	}{
		{"pkg limited", true},
		{"pkg", false},
		{"pkg non-supported", true},                  // neither version nor date
		{"pkg non-supported 1.0-1 2025-02-30", true}, // not a date: details
		{"pkg(unclosed limited", false},              // not a regular expression
		{"(?<!x)pkg limited", false},                 // Perl only
		{"pkgé limited", false},
		{strings.Repeat("a", maxPatternLen+1) + " limited", false},
		{"pkg Limited", false},
	} {
		if _, ok := parseLine(tc.line); ok != tc.ok {
			t.Errorf("%q: %v", tc.line, ok)
		}
	}
	e, _ := parseLine("pkg non-supported 1.0-1 2025-02-30 text")
	if e.Ends != "" || e.Details != "2025-02-30 text" {
		t.Errorf("%+v", e)
	}
	if e, _ := parseLine("pkg limited " + strings.Repeat("x", maxDetailsLen+1)); e.Details != "" {
		t.Error("long details kept")
	}
}

func TestCompile(t *testing.T) {
	re, err := Compile("golang.*")
	if err != nil || !re.MatchString("golang-1.19") || re.MatchString("xgolang") {
		t.Errorf("golang.*: %v", err)
	}
	re, _ = Compile("python2.7")
	if !re.MatchString("python2.7") || re.MatchString("python2.7-extra") {
		t.Error("python2.7 must match the whole name")
	}
}

func TestParseRejects(t *testing.T) {
	for name, data := range map[string][]byte{
		"not a tar":  []byte("security-support.deb12\nfoo limited\n"),
		"no lists":   archive(t, map[string]string{"README": "x"}, "README"),
		"twice":      archive(t, map[string]string{"a/security-support.deb12": "a limited", "b/security-support.deb12": "b limited"}, "a/security-support.deb12", "b/security-support.deb12"),
		"long line":  archive(t, map[string]string{"security-support.deb12": strings.Repeat("x", maxLineLen+1)}, "security-support.deb12"),
		"many lines": archive(t, map[string]string{"security-support.deb12": strings.Repeat("p limited\n", MaxEntries+1)}, "security-support.deb12"),
	} {
		if _, err := Parse(bytes.NewReader(data), func(store.SecuritySupport) error { return nil }); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseList(f *testing.F) {
	if b, err := os.ReadFile(fixtures + "security-support.deb12"); err == nil {
		f.Add(b)
	}
	f.Add([]byte("a non-supported 1:2.3-4 2025-01-01 x\nb.* limited\n(c supported\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var seq int64
		n, _, _ := ParseList(bytes.NewReader(data), "12", func(e store.SecuritySupport) error {
			seq++
			if e.Seq != seq || e.Release != "12" || len(e.Pattern) > maxPatternLen || len(e.Details) > maxDetailsLen {
				t.Fatalf("invalid entry %+v", e)
			}
			if _, err := Compile(e.Pattern); err != nil {
				t.Fatalf("pattern %q: %v", e.Pattern, err)
			}
			switch e.Status {
			case StatusEnded:
				if (e.LastVersion != "" && !validVersion(e.LastVersion)) || (e.Ends != "" && !validDate(e.Ends)) {
					t.Fatalf("ended entry %+v", e)
				}
			case StatusLimited, StatusSupported:
				if e.LastVersion != "" || e.Ends != "" {
					t.Fatalf("entry %+v", e)
				}
			default:
				t.Fatalf("status %q", e.Status)
			}
			return nil
		})
		if n != seq {
			t.Fatalf("%d records, %d emitted", n, seq)
		}
	})
}
