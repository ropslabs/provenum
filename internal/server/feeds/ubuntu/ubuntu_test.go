package ubuntu

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// fixtures holds real records in the tarball's layout (README.md there:
// CC BY-SA 4.0, Canonical Ltd.).
const fixtures = "../../../../testdata/feeds/ubuntu-osv"

var lts = []string{"20.04", "22.04", "24.04", "26.04"}

type file struct {
	name string
	body string
	dir  bool
}

// tarOf builds a tar stream like the tarball's.
func tarOf(t testing.TB, files ...file) []byte {
	t.Helper()
	b, err := tarBytes(files...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tarBytes(files ...file) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}
		if f.dir {
			h = &tar.Header{Name: f.name, Mode: 0o755, Typeflag: tar.TypeDir}
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fixtureTar is the fixtures as a tar stream, with the directories and
// files the parser must pass over.
func fixtureTar(t testing.TB) []byte {
	t.Helper()
	files := []file{{name: "osv/", dir: true}, {name: "osv/usn/", dir: true},
		{name: "osv/usn/USN-9999-1.json", body: `{"id": "USN-9999-1"}`},
		{name: "osv/lsn/LSN-0999-1.json", body: `{"id": "LSN-0999-1"}`}}
	err := filepath.WalkDir(fixtures, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(fixtures, p)
		files = append(files, file{name: filepath.ToSlash(rel), body: string(b)})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tarOf(t, files...)
}

func parseAll(t testing.TB, data []byte, keep func(string) bool) ([]store.UbuntuAdvisory, Result, error) {
	t.Helper()
	var rows []store.UbuntuAdvisory
	res, err := Parse(bytes.NewReader(data), keep, func(a store.UbuntuAdvisory) error {
		rows = append(rows, a)
		return nil
	})
	return rows, res, err
}

func TestParseFixtures(t *testing.T) {
	rows, res, err := parseAll(t, fixtureTar(t), Only(lts))
	if err != nil {
		t.Fatal(err)
	}
	want := Result{Records: 12, Skipped: 9, Files: 6, Withdrawn: 1, Releases: lts}
	if !reflect.DeepEqual(res, want) {
		t.Errorf("result %+v, want %+v", res, want)
	}
	slices.SortFunc(rows, func(a, b store.UbuntuAdvisory) int {
		return strings.Compare(a.Advisory+a.Release+a.Source, b.Advisory+b.Release+b.Source)
	})
	wantRows := []store.UbuntuAdvisory{
		// Fixed in the standard 22.04 and 24.04 archives, in 20.04 only
		// through Pro (ESM Infra); 16.04 and 18.04 are not imported.
		{Release: "20.04", Source: "libfile-find-rule-perl", Advisory: "CVE-2011-10007", Pro: true, FixedVersion: "0.34-1ubuntu0.20.04.1~esm1", Priority: "medium"},
		{Release: "22.04", Source: "libfile-find-rule-perl", Advisory: "CVE-2011-10007", FixedVersion: "0.34-1ubuntu0.22.04.1", Priority: "medium"},
		{Release: "24.04", Source: "libfile-find-rule-perl", Advisory: "CVE-2011-10007", FixedVersion: "0.34-3ubuntu0.24.04.1", Priority: "medium"},
		// Unfixed: no fixed version.
		{Release: "20.04", Source: "db4o", Advisory: "CVE-2014-1869", Priority: "negligible"},
		{Release: "22.04", Source: "db4o", Advisory: "CVE-2014-1869", Priority: "negligible"},
		// A kernel variant; the Realtime kernel is not imported.
		{Release: "24.04", Source: "linux-gcp-6.14", Advisory: "CVE-2025-37818", FixedVersion: "6.14.0-1011.11~24.04.1", Priority: "medium"},
		// FIPS and the interim 25.10 are not imported.
		{Release: "24.04", Source: "gnutls28", Advisory: "CVE-2026-5419", FixedVersion: "3.8.3-1.1ubuntu3.6", Priority: "medium"},
		{Release: "26.04", Source: "gnutls28", Advisory: "CVE-2026-5419", FixedVersion: "3.8.12-2ubuntu1.1", Priority: "medium"},
		// A universe package fixed only in Ubuntu Pro; the interim 26.10
		// is not imported.
		{Release: "20.04", Source: "tesseract", Advisory: "CVE-2026-88049", Pro: true, FixedVersion: "4.1.1-2ubuntu0.1~esm1", Priority: "medium"},
		{Release: "22.04", Source: "tesseract", Advisory: "CVE-2026-88049", Pro: true, FixedVersion: "4.1.1-2.1ubuntu0.1~esm1", Priority: "medium"},
		{Release: "24.04", Source: "tesseract", Advisory: "CVE-2026-88049", Pro: true, FixedVersion: "5.3.4-1ubuntu0.1~esm1", Priority: "medium"},
		{Release: "26.04", Source: "tesseract", Advisory: "CVE-2026-88049", Pro: true, FixedVersion: "5.5.0-1ubuntu0.1~esm1", Priority: "medium"},
	}
	if !reflect.DeepEqual(rows, wantRows) {
		t.Errorf("rows:\n%+v\nwant:\n%+v", rows, wantRows)
	}
}

func TestParseSelectsReleases(t *testing.T) {
	rows, res, err := parseAll(t, fixtureTar(t), Only([]string{"24.04"}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 4 || res.Skipped != 17 || !reflect.DeepEqual(res.Releases, []string{"24.04"}) {
		t.Errorf("result %+v", res)
	}
	for _, r := range rows {
		if r.Release != "24.04" {
			t.Errorf("row of another release: %+v", r)
		}
	}
	// No selection: every LTS release, including those Provenum does not
	// match by default; interim releases, FIPS, Realtime and BlueField
	// stay out.
	_, res, err = parseAll(t, fixtureTar(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"16.04", "18.04", "20.04", "22.04", "24.04", "26.04"}; !reflect.DeepEqual(res.Releases, want) {
		t.Errorf("releases %v, want %v", res.Releases, want)
	}
	if res.Skipped != 4 {
		t.Errorf("skipped %d, want 4 (25.10, 26.10, FIPS, Realtime)", res.Skipped)
	}
}

// rec is a record file with one affected entry of Ubuntu:24.04:LTS.
func rec(id, affected string) file {
	return file{name: "osv/cve/2026/" + id + ".json",
		body: `{"id": "` + id + `", "severity": [{"type": "Ubuntu", "score": "high"}], "affected": [` + affected + `]}`}
}

const fixedOpenSSL = `{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
	"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}]}]}`

func TestParseInvalid(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   []file
		rows    int
		dropped int64
	}{
		{"valid", []file{rec("UBUNTU-CVE-2026-0001", fixedOpenSSL)}, 1, 0},
		{"malformed JSON", []file{{name: "osv/cve/2026/UBUNTU-CVE-2026-0001.json", body: `{"id": `}}, 0, 1},
		{"ID not the file's", []file{{name: "osv/cve/2026/UBUNTU-CVE-2026-0002.json", body: rec("UBUNTU-CVE-2026-0001", fixedOpenSSL).body}}, 0, 1},
		{"ID not a CVE", []file{{name: "osv/cve/2026/UBUNTU-CVE-2026-0001.json", body: rec("USN-1-1", fixedOpenSSL).body}}, 0, 1},
		{"record twice", []file{rec("UBUNTU-CVE-2026-0001", fixedOpenSSL), rec("UBUNTU-CVE-2026-0001", fixedOpenSSL)}, 1, 1},
		{"affected twice", []file{rec("UBUNTU-CVE-2026-0001", fixedOpenSSL+","+fixedOpenSSL)}, 1, 1},
		{"standard and Pro", []file{rec("UBUNTU-CVE-2026-0001", fixedOpenSSL+","+strings.Replace(fixedOpenSSL, "Ubuntu:24.04", "Ubuntu:Pro:24.04", 1))}, 2, 0},
		{"bad source name", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `"openssl"`, `"Open SSL"`, 1))}, 0, 1},
		{"GIT range", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, "ECOSYSTEM", "GIT", 1))}, 0, 1},
		{"introduced later", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `"introduced": "0"`, `"introduced": "3.0.2"`, 1))}, 0, 1},
		{"fixed first", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.5"}`, `{"fixed": "3.0.13-0ubuntu3.5"}, {"introduced": "0"}`, 1))}, 0, 1},
		{"two fixed", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `{"fixed": "3.0.13-0ubuntu3.5"}`, `{"fixed": "1"}, {"fixed": "2"}`, 1))}, 0, 1},
		{"invalid version", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, "3.0.13-0ubuntu3.5", "3.0 13", 1))}, 0, 1},
		{"two ranges", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `"ranges": [`, `"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}, `, 1))}, 0, 1},
		{"unknown override", []file{rec("UBUNTU-CVE-2026-0001", strings.Replace(fixedOpenSSL, `"ranges"`, `"ecosystem_specific": {"ubuntu_priority": "urgent"}, "ranges"`, 1))}, 0, 1},
		{"not under osv/cve", []file{{name: "osv/usn/UBUNTU-CVE-2026-0001.json", body: rec("UBUNTU-CVE-2026-0001", fixedOpenSSL).body}}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, res, err := parseAll(t, tarOf(t, tc.files...), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != tc.rows || res.Dropped != tc.dropped {
				t.Errorf("%d rows, %d dropped; want %d, %d (%+v)", len(rows), res.Dropped, tc.rows, tc.dropped, rows)
			}
		})
	}
}

// A package's ubuntu_priority overrides the record's priority; an unknown
// record priority is kept as none.
func TestParsePriority(t *testing.T) {
	override := strings.Replace(fixedOpenSSL, `"ranges"`, `"ecosystem_specific": {"ubuntu_priority": "low", "binaries": [{"binary_name": "openssl"}]}, "ranges"`, 1)
	unknown := file{name: "osv/cve/2026/UBUNTU-CVE-2026-0002.json",
		body: `{"id": "UBUNTU-CVE-2026-0002", "severity": [{"type": "Ubuntu", "score": "untriaged"}], "affected": [` + fixedOpenSSL + `]}`}
	rows, _, err := parseAll(t, tarOf(t, rec("UBUNTU-CVE-2026-0001", override), unknown), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Priority != "low" || rows[1].Priority != "" {
		t.Fatalf("rows %+v", rows)
	}
}

func TestParseLimits(t *testing.T) {
	big := rec("UBUNTU-CVE-2026-0001", fixedOpenSSL)
	_, err := parse(bytes.NewReader(tarOf(t, big)), nil, func(store.UbuntuAdvisory) error { return nil },
		limits{file: int64(len(big.body)) - 1, records: 10, rows: 10})
	if err == nil || !strings.Contains(err.Error(), "bytes, more than") {
		t.Errorf("file limit: %v", err)
	}
	two := tarOf(t, big, rec("UBUNTU-CVE-2026-0002", fixedOpenSSL))
	_, err = parse(bytes.NewReader(two), nil, func(store.UbuntuAdvisory) error { return nil }, limits{file: 1 << 20, records: 1, rows: 10})
	if err == nil || !strings.Contains(err.Error(), "more than 1 records") {
		t.Errorf("record limit: %v", err)
	}
	_, err = parse(bytes.NewReader(two), nil, func(store.UbuntuAdvisory) error { return nil }, limits{file: 1 << 20, records: 10, rows: 1})
	if err == nil || !strings.Contains(err.Error(), "more than 1 rows") {
		t.Errorf("row limit: %v", err)
	}
	if _, _, err := parseAll(t, []byte("not a tar stream, but long enough to be read as a header block"), nil); err == nil {
		t.Error("broken tar accepted")
	}
}

func FuzzParse(f *testing.F) {
	err := filepath.WalkDir(fixtures, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		f.Add(strings.TrimSuffix(filepath.Base(p), ".json"), b)
		return err
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("UBUNTU-CVE-2026-0001", []byte(rec("UBUNTU-CVE-2026-0001", fixedOpenSSL).body))
	f.Fuzz(func(t *testing.T, id string, body []byte) {
		data, err := tarBytes(file{name: "osv/cve/2026/" + id + ".json", body: string(body)})
		if err != nil {
			t.Skip("not a name tar can hold")
		}
		var n int64
		res, err := parse(bytes.NewReader(data), Only(lts), func(a store.UbuntuAdvisory) error {
			n++
			if !sourcePattern.MatchString(a.Source) || len(a.Source) > maxNameLen || !strings.HasPrefix(a.Advisory, "CVE-") ||
				"UBUNTU-"+a.Advisory != id || !slices.Contains(lts, a.Release) {
				t.Fatalf("invalid row emitted: %+v", a)
			}
			if a.FixedVersion != "" && !validVersion(a.FixedVersion) {
				t.Fatalf("invalid fixed version: %+v", a)
			}
			if a.Priority != "" && !slices.Contains(Priorities, a.Priority) {
				t.Fatalf("invalid priority: %+v", a)
			}
			return nil
		}, limits{file: 1 << 20, records: 10, rows: 1000})
		if res.Records != n || res.Records+res.Dropped+res.Skipped > 1000 {
			t.Fatalf("result %+v, %d rows emitted", res, n)
		}
		if err == nil && n > 0 && len(res.Releases) == 0 {
			t.Fatalf("rows without releases: %+v", res)
		}
	})
}
