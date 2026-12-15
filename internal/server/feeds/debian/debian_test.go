package debian

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

const fixture = "../../../../testdata/feeds/debian-tracker/tracker-synthetic.json"

func parseAll(t testing.TB, data []byte) ([]store.DebianAdvisory, Result, error) {
	t.Helper()
	var rows []store.DebianAdvisory
	res, err := Parse(bytes.NewReader(data), nil, func(a store.DebianAdvisory) error {
		rows = append(rows, a)
		return nil
	})
	return rows, res, err
}

func TestParseFixture(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	rows, res, err := parseAll(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 26 || res.Dropped != 0 || len(rows) != 26 {
		t.Fatalf("result %+v, %d rows", res, len(rows))
	}
	if want := []string{"bookworm", "forky", "sid", "trixie"}; !reflect.DeepEqual(res.Releases, want) {
		t.Errorf("releases %v, want %v", res.Releases, want)
	}
	if want := []string{"bookworm", "trixie"}; !reflect.DeepEqual(res.Supported, want) {
		t.Errorf("supported %v, want %v", res.Supported, want)
	}
	byKey := map[string]store.DebianAdvisory{}
	for _, r := range rows {
		byKey[r.Release+" "+r.Source+" "+r.Advisory] = r
	}
	for _, want := range []store.DebianAdvisory{
		// TEMP IDs are advisory IDs of their own (ADR 0010).
		{Release: "bookworm", Source: "adduser", Advisory: "TEMP-0000000-0A1B2C", Status: "resolved", FixedVersion: "3.77", Urgency: "low", RepoVersion: "3.134"},
		{Release: "bookworm", Source: "libbpf", Advisory: "CVE-2099-0201", Status: "resolved", FixedVersion: "1:1.1.0-1", Urgency: "medium", RepoVersion: "1:1.1.0-1"},
		{Release: "bookworm", Source: "curl", Advisory: "CVE-2099-0101", Status: "undetermined", Urgency: "not yet assigned", RepoVersion: "7.88.1-10+deb12u99"},
		{Release: "trixie", Source: "curl", Advisory: "CVE-2099-0101", Status: "open", Urgency: "unimportant", RepoVersion: "8.14.1-2"},
		{Release: "bookworm", Source: "linux", Advisory: "CVE-2099-0301", Status: "resolved", FixedVersion: "6.1.158-1", Urgency: "not yet assigned", NextPointUpdate: true, RepoVersion: "6.1.158-1"},
		{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-0401", Status: "open", Urgency: "not yet assigned", NoDSA: "Minor issue", RepoVersion: "3.0.18-1~deb12u1"},
		{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-0401", Status: "open", Urgency: "not yet assigned", NoDSA: "Fix along with future update", NoDSAReason: "postponed", RepoVersion: "3.5.4-1~deb13u1"},
		{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-0402", Status: "resolved", FixedVersion: "0", Urgency: "not yet assigned", RepoVersion: "3.5.4-1~deb13u1"},
		{Release: "bookworm", Source: "wpewebkit", Advisory: "CVE-2099-0501", Status: "open", Urgency: "not yet assigned", NoDSA: "Not covered by security support", NoDSAReason: "ignored", RepoVersion: "2.38.6-1~deb12u1"},
		{Release: "trixie", Source: "wpewebkit", Advisory: "CVE-2099-0501", Status: "open", Urgency: "end-of-life", RepoVersion: "2.48.1-2"},
	} {
		if got := byKey[want.Release+" "+want.Source+" "+want.Advisory]; got != want {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	}
}

func TestParseCases(t *testing.T) {
	const ok = `"bookworm": {"status": "resolved", "fixed_version": "1.0-1", "urgency": "low"}`
	for _, tc := range []struct {
		name             string
		in               string
		records, dropped int64
		err              string
	}{
		{"empty export", `{}`, 0, 0, ""},
		{"no releases", `{"zlib": {"CVE-2099-0001": {"description": "x"}}}`, 0, 0, ""},
		{"invalid source name", `{"Zlib_": {"CVE-2099-0001": {"releases": {` + ok + `, "sid": {"status": "open", "urgency": "low"}}}}}`, 0, 2, ""},
		{"invalid advisory", `{"zlib": {"GHSA-xxxx": {"releases": {` + ok + `}}, "CVE-2099-0001": {"releases": {` + ok + `}}}}`, 1, 1, ""},
		{"TEMP lowercase hex", `{"zlib": {"TEMP-0000000-abcdef": {"releases": {` + ok + `}}}}`, 0, 1, ""},
		{"duplicate source", `{"zlib": {"CVE-2099-0001": {"releases": {` + ok + `}}}, "zlib": {"CVE-2099-0001": {"releases": {` + ok + `}}}}`, 1, 1, ""},
		{"unknown status", `{"zlib": {"CVE-2099-0001": {"releases": {` + ok + `, "sid": {"status": "fixed", "urgency": "low"}}}}}`, 1, 1, ""},
		{"resolved without version", `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "resolved", "urgency": "low"}}}}}`, 0, 1, ""},
		{"invalid version", `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "resolved", "fixed_version": "1.0 -1", "urgency": "low"}}}}}`, 0, 1, ""},
		{"open with version", `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "open", "fixed_version": "1.0-1", "urgency": "low"}}}}}`, 0, 1, ""},
		{"invalid release", `{"zlib": {"CVE-2099-0001": {"releases": {"Bookworm": {"status": "open", "urgency": "low"}}}}}`, 0, 1, ""},
		{"control character", `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "open", "urgency": "low", "nodsa": "a\u001bb"}}}}}`, 0, 1, ""},
		{"invalid urgency", `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "open", "urgency": "HIGH!"}}}}}`, 0, 1, ""},
		{"wrong type in a release", `{"zlib": {"CVE-2099-0001": {"releases": {` + ok + `, "sid": {"status": 5}}}}}`, 1, 1, ""},
		{"wrong type of releases", `{"zlib": {"CVE-2099-0001": {"releases": []}, "CVE-2099-0002": {"releases": {` + ok + `}}}}`, 1, 1, ""},
		{"not an object", `[]`, 0, 0, `want "{"`},
		{"source not an object", `{"zlib": []}`, 0, 0, `want "{"`},
		{"truncated", `{"zlib": {"CVE-2099-0001": {"releases": {` + ok, 0, 0, "unexpected EOF"},
		{"data after the export", `{} {}`, 0, 0, "data after the export"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, res, err := parseAll(t, []byte(tc.in))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if res.Records != tc.records || res.Dropped != tc.dropped {
				t.Fatalf("records %d dropped %d, want %d %d", res.Records, res.Dropped, tc.records, tc.dropped)
			}
		})
	}
}

func TestParseSelectedReleases(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var rows []store.DebianAdvisory
	res, err := Parse(bytes.NewReader(data), Only([]string{"bookworm", "trixie"}), func(a store.DebianAdvisory) error {
		rows = append(rows, a)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 15 || res.Skipped != 11 || res.Dropped != 0 || len(rows) != 15 {
		t.Fatalf("result %+v, %d rows", res, len(rows))
	}
	if want := []string{"bookworm", "trixie"}; !reflect.DeepEqual(res.Releases, want) || !reflect.DeepEqual(res.Supported, want) {
		t.Fatalf("releases %v, supported %v", res.Releases, res.Supported)
	}
	for _, r := range rows {
		if r.Release != "bookworm" && r.Release != "trixie" {
			t.Fatalf("row of an unselected release: %+v", r)
		}
	}
	// Invalid rows of unselected releases are skipped, not counted as
	// dropped; a scan that keeps nothing still finds the supported releases.
	in := `{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "fixed"}, "bookworm": {"status": "open", "urgency": "low", "repositories": {"bookworm-security": "1"}}}}}}`
	res, err = Parse(strings.NewReader(in), func(string) bool { return false }, nil)
	if err != nil || res.Records != 0 || res.Dropped != 0 || res.Skipped != 2 || strings.Join(res.Supported, " ") != "bookworm" {
		t.Fatalf("scan: %+v %v", res, err)
	}
}

func TestParseTooManyRows(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	_, err = parse(bytes.NewReader(data), nil, func(store.DebianAdvisory) error { return nil }, 10)
	if err == nil || !strings.Contains(err.Error(), "more than 10 rows") {
		t.Fatalf("err %v", err)
	}
}

func FuzzParse(f *testing.F) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{"zlib": {"TEMP-0000000-ABCDEF": {"releases": {"sid": {"status": "open", "urgency": "low"}}}}}`))
	f.Add([]byte(`{"zlib": {"CVE-2099-0001": {"releases": {"sid": {"status": "resolved", "fixed_version": "1:2.0~rc1-1+b1", "urgency": "low"}}}}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		var n int64
		res, err := parse(bytes.NewReader(in), Only([]string{"bookworm", "trixie", "sid"}), func(a store.DebianAdvisory) error {
			n++
			if !sourcePattern.MatchString(a.Source) || !advisoryPattern.MatchString(a.Advisory) ||
				!releasePattern.MatchString(a.Release) || !validText(a.NoDSA, maxNoteLen) {
				t.Fatalf("invalid row emitted: %+v", a)
			}
			if a.Release != "bookworm" && a.Release != "trixie" && a.Release != "sid" {
				t.Fatalf("row of an unselected release: %+v", a)
			}
			if (a.Status == "resolved") != (a.FixedVersion != "") {
				t.Fatalf("status and fixed version disagree: %+v", a)
			}
			return nil
		}, 1000)
		if res.Records != n || res.Records+res.Dropped+res.Skipped > 1000 {
			t.Fatalf("result %+v, %d rows emitted", res, n)
		}
		if err == nil && n > 0 && len(res.Releases) == 0 {
			t.Fatalf("rows without releases: %+v", res)
		}
	})
}

// The newest valid version of the release's own suites is kept; other
// suites, "0" and invalid versions are not, and do not drop the row.
func TestRepoVersion(t *testing.T) {
	for _, tc := range []struct {
		repos string
		want  string
	}{
		{`{"bookworm": "1.22.1-9+deb12u9", "bookworm-security": "1.22.1-9+deb12u12"}`, "1.22.1-9+deb12u12"},
		{`{"bookworm": "3.0.20-1~deb12u2", "bookworm-security": "3.0.19-1~deb12u1"}`, "3.0.20-1~deb12u2"},
		{`{"bookworm-security": "1:1.1.0-1"}`, "1:1.1.0-1"},
		{`{"bookworm-backports": "9.9-1~bpo12+1", "trixie": "9.0-1"}`, ""},
		{`{"bookworm": "not a version!", "bookworm-security": "2.0-1"}`, "2.0-1"},
		{`{"bookworm": "0"}`, ""},
		{`{"bookworm": 7}`, ""},
		{`{}`, ""},
	} {
		in := `{"nginx": {"CVE-2099-0001": {"releases": {"bookworm": {"status": "open", "repositories": ` + tc.repos + `}}}}}`
		rows, res, err := parseAll(t, []byte(in))
		if err != nil || res.Dropped != 0 || len(rows) != 1 {
			t.Fatalf("%s: %v, %+v", tc.repos, err, res)
		}
		if rows[0].RepoVersion != tc.want {
			t.Errorf("%s: repo version %q, want %q", tc.repos, rows[0].RepoVersion, tc.want)
		}
	}
}
