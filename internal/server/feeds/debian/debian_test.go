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
	res, err := Parse(bytes.NewReader(data), func(a store.DebianAdvisory) error {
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
	byKey := map[string]store.DebianAdvisory{}
	for _, r := range rows {
		byKey[r.Release+" "+r.Source+" "+r.Advisory] = r
	}
	for _, want := range []store.DebianAdvisory{
		// TEMP IDs are advisory IDs of their own (ADR 0010).
		{Release: "bookworm", Source: "adduser", Advisory: "TEMP-0000000-0A1B2C", Status: "resolved", FixedVersion: "3.77", Urgency: "low"},
		{Release: "bookworm", Source: "libbpf", Advisory: "CVE-2099-0201", Status: "resolved", FixedVersion: "1:1.1.0-1", Urgency: "medium"},
		{Release: "bookworm", Source: "curl", Advisory: "CVE-2099-0101", Status: "undetermined", Urgency: "not yet assigned"},
		{Release: "trixie", Source: "curl", Advisory: "CVE-2099-0101", Status: "open", Urgency: "unimportant"},
		{Release: "bookworm", Source: "linux", Advisory: "CVE-2099-0301", Status: "resolved", FixedVersion: "6.1.158-1", Urgency: "not yet assigned", NextPointUpdate: true},
		{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-0401", Status: "open", Urgency: "not yet assigned", NoDSA: "Minor issue"},
		{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-0401", Status: "open", Urgency: "not yet assigned", NoDSA: "Fix along with future update", NoDSAReason: "postponed"},
		{Release: "trixie", Source: "openssl", Advisory: "CVE-2099-0402", Status: "resolved", FixedVersion: "0", Urgency: "not yet assigned"},
		{Release: "bookworm", Source: "wpewebkit", Advisory: "CVE-2099-0501", Status: "open", Urgency: "not yet assigned", NoDSA: "Not covered by security support", NoDSAReason: "ignored"},
		{Release: "trixie", Source: "wpewebkit", Advisory: "CVE-2099-0501", Status: "open", Urgency: "end-of-life"},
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

func TestParseTooManyRows(t *testing.T) {
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	_, err = parse(bytes.NewReader(data), func(store.DebianAdvisory) error { return nil }, 10)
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
		res, err := parse(bytes.NewReader(in), func(a store.DebianAdvisory) error {
			n++
			if !sourcePattern.MatchString(a.Source) || !advisoryPattern.MatchString(a.Advisory) ||
				!releasePattern.MatchString(a.Release) || !validText(a.NoDSA, maxNoteLen) {
				t.Fatalf("invalid row emitted: %+v", a)
			}
			if (a.Status == "resolved") != (a.FixedVersion != "") {
				t.Fatalf("status and fixed version disagree: %+v", a)
			}
			return nil
		}, 1000)
		if res.Records != n || res.Records+res.Dropped > 1000 {
			t.Fatalf("result %+v, %d rows emitted", res, n)
		}
		if err == nil && n > 0 && len(res.Releases) == 0 {
			t.Fatalf("rows without releases: %+v", res)
		}
	})
}
