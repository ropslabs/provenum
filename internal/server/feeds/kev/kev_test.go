package kev

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

const fixture = "../../../../testdata/feeds/kev/catalog-excerpt.json"

func parse(t *testing.T, data string) ([]store.KEVEntry, Result, error) {
	t.Helper()
	var got []store.KEVEntry
	res, err := Parse(strings.NewReader(data), func(e store.KEVEntry) error {
		got = append(got, e)
		return nil
	})
	return got, res, err
}

func TestParseFixture(t *testing.T) {
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	got, res, err := parse(t, string(b))
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "2026.12.04" || res.Released != "2026-12-04T18:49:17.5459Z" || res.Records != 4 || res.Dropped != 0 || len(got) != 4 {
		t.Fatalf("result %+v, %d entries", res, len(got))
	}
	want := store.KEVEntry{CVE: "CVE-2024-1086", DateAdded: "2024-05-30", DueDate: "2024-06-20", Ransomware: true,
		Vendor: "Linux", Product: "Kernel", Name: "Linux Kernel Use-After-Free Vulnerability",
		ShortDescription: "Linux kernel contains a use-after-free vulnerability in the netfilter: nf_tables component that allows an attacker to achieve local privilege escalation.",
		RequiredAction:   "Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.",
		Notes: "This vulnerability affects a common open-source component, third-party library, or a protocol used by different products. " +
			"Please check with specific vendors for information on patching status. For more information, please see: " +
			"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f342de4e2f33e0e39165d8639387aa6c19dff660;   https://nvd.nist.gov/vuln/detail/CVE-2024-1086"}
	if got[0] != want {
		t.Errorf("first entry\n got %+v\nwant %+v", got[0], want)
	}
	if got[1].CVE != "CVE-2023-4911" || got[1].Ransomware {
		t.Errorf("second entry %+v", got[1])
	}
}

func TestParse(t *testing.T) {
	ok := `{"cveID":"CVE-2024-0001","vendorProject":"V","product":"P","vulnerabilityName":"N","dateAdded":"2024-01-02","dueDate":"2024-01-23","knownRansomwareCampaignUse":"Unknown","newField":{"x":[1,2]}}`
	for _, tc := range []struct {
		name    string
		data    string
		records int64
		dropped int64
		err     string
	}{
		{"one entry, unknown fields ignored", `{"title":"t","extra":[1],"count":1,"vulnerabilities":[` + ok + `]}`, 1, 0, ""},
		{"no count is accepted", `{"vulnerabilities":[` + ok + `]}`, 1, 0, ""},
		{"duplicate dropped", `{"count":2,"vulnerabilities":[` + ok + `,` + ok + `]}`, 1, 1, ""},
		{"invalid CVE dropped", `{"count":2,"vulnerabilities":[` + ok + `,{"cveID":"CVE-24-1","dateAdded":"2024-01-02"}]}`, 1, 1, ""},
		{"invalid date dropped", `{"count":2,"vulnerabilities":[` + ok + `,{"cveID":"CVE-2024-0002","dateAdded":"02.01.2024"}]}`, 1, 1, ""},
		{"wrong field type dropped", `{"count":2,"vulnerabilities":[` + ok + `,{"cveID":2024,"dateAdded":"2024-01-02"}]}`, 1, 1, ""},
		{"control character dropped", `{"count":2,"vulnerabilities":[` + ok + `,{"cveID":"CVE-2024-0002","dateAdded":"2024-01-02","product":"a\u001b[31mb"}]}`, 1, 1, ""},
		{"count mismatch: truncated", `{"count":3,"vulnerabilities":[` + ok + `]}`, 1, 0, "says 3 entries but contains 1"},
		{"truncated JSON", `{"count":1,"vulnerabilities":[` + ok, 1, 0, "unexpected end"},
		{"no list", `{"count":0}`, 0, 0, "no vulnerabilities list"},
		{"list twice", `{"vulnerabilities":[],"vulnerabilities":[]}`, 0, 0, "listed twice"},
		{"not an object", `[]`, 0, 0, "want"},
		{"trailing data", `{"vulnerabilities":[]} {}`, 0, 0, "data after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, res, err := parse(t, tc.data)
			if tc.err == "" && err != nil {
				t.Fatal(err)
			}
			if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			if res.Records != tc.records || res.Dropped != tc.dropped {
				t.Errorf("records %d dropped %d, want %d %d", res.Records, res.Dropped, tc.records, tc.dropped)
			}
		})
	}
}

// CISA's texts are kept when acceptable and left out otherwise; they never
// cost the entry (it would lose its P0).
func TestParseTexts(t *testing.T) {
	entry := func(notes string) string {
		return `{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02",` +
			`"shortDescription":"  What it is.  ","requiredAction":"Apply updates per vendor instructions.","notes":` + notes + `}]}`
	}
	for _, tc := range []struct {
		name, notes, want string
	}{
		{"kept", `"See https://example.test/advisory."`, "See https://example.test/advisory."},
		{"empty", `""`, ""},
		{"too long: left out", `"` + strings.Repeat("x", maxTextLen+1) + `"`, ""},
		{"control character: left out", `"a\u001b[31mb"`, ""},
		{"newline: left out", `"line one\nline two"`, ""}, // JSON escape: a real newline in the text
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, res, err := parse(t, entry(tc.notes))
			if err != nil || res.Records != 1 || res.Dropped != 0 || len(got) != 1 {
				t.Fatalf("%+v %v", res, err)
			}
			if got[0].Notes != tc.want {
				t.Errorf("notes %q, want %q", got[0].Notes, tc.want)
			}
			if got[0].ShortDescription != "What it is." || got[0].RequiredAction != "Apply updates per vendor instructions." {
				t.Errorf("texts %+v", got[0])
			}
		})
	}
}

func TestParseTooManyEntries(t *testing.T) {
	var b bytes.Buffer
	b.WriteString(`{"vulnerabilities":[`)
	for i := range MaxEntries + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{}`)
	}
	b.WriteString(`]}`)
	_, _, err := parse(t, b.String())
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err %v", err)
	}
}

func FuzzParse(f *testing.F) {
	if b, err := os.ReadFile(fixture); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"count":1,"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2024-01-02"}]}`))
	f.Add([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-0001"},{}],"x":{"y":[[[]]]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		seen := map[string]bool{}
		res, _ := Parse(bytes.NewReader(data), func(e store.KEVEntry) error {
			if seen[e.CVE] || !cvePattern.MatchString(e.CVE) || len(e.Name) > maxFieldLen {
				t.Fatalf("emitted invalid or duplicate entry %+v", e)
			}
			seen[e.CVE] = true
			return nil
		})
		if res.Records != int64(len(seen)) || res.Records+res.Dropped > MaxEntries {
			t.Fatalf("result %+v, %d emitted", res, len(seen))
		}
	})
}
