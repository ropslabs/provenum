package epss

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

const fixture = "../../../../testdata/feeds/epss/scores-excerpt.csv"

func parse(t *testing.T, data string) ([]store.EPSSScore, Result, error) {
	t.Helper()
	var got []store.EPSSScore
	res, err := Parse(strings.NewReader(data), func(s store.EPSSScore) error {
		got = append(got, s)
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
	if res.ModelVersion != "v2026.06.15" || res.ScoreDate != "2026-12-07" || res.Records != 8 || res.Dropped != 0 || len(got) != 8 {
		t.Fatalf("result %+v, %d scores", res, len(got))
	}
	// PwnKit, as on 2026-12-07.
	if got[2] != (store.EPSSScore{CVE: "CVE-2021-4034", EPSS: 0.94921, Percentile: 0.9986}) {
		t.Errorf("third row %+v", got[2])
	}
	if got[1].EPSS != 0.99999 || got[1].Percentile != 1 {
		t.Errorf("log4shell %+v", got[1])
	}
}

func TestParse(t *testing.T) {
	const head = "#model_version:v2026.06.15,score_date:2026-12-07T12:00:35Z\ncve,epss,percentile\n"
	for _, tc := range []struct {
		name    string
		data    string
		records int64
		dropped int64
		err     string
	}{
		{"one row", head + "CVE-2024-0001,0.5,0.9\n", 1, 0, ""},
		{"CRLF and no final newline", strings.ReplaceAll(head, "\n", "\r\n") + "CVE-2024-0001,0.5,0.9", 1, 0, ""},
		{"no rows", head, 0, 0, ""},
		{"duplicate dropped", head + "CVE-2024-0001,0.5,0.9\nCVE-2024-0001,0.1,0.2\n", 1, 1, ""},
		{"out of range dropped", head + "CVE-2024-0001,1.5,0.9\nCVE-2024-0002,0.5,-0.1\nCVE-2024-0003,NaN,0.1\nCVE-2024-0004,0.1,0.1\n", 1, 3, ""},
		{"bad CVE dropped", head + "CVE-24-1,0.5,0.9\nCVE-2024-0002,0.5,0.9\n", 1, 1, ""},
		{"wrong field count dropped", head + "CVE-2024-0001,0.5\nCVE-2024-0002,0.5,0.9,x\n\nCVE-2024-0003,0.5,0.9\n", 1, 3, ""},
		{"no comment", "cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n", 0, 0, "want the #model_version comment"},
		{"bad model version", "#model_version:2026,score_date:2026-12-07T12:00:35Z\ncve,epss,percentile\n", 0, 0, "model_version"},
		{"bad score date", "#model_version:v2026.06.15,score_date:yesterday\ncve,epss,percentile\n", 0, 0, "score_date"},
		{"other header", "#model_version:v2026.06.15,score_date:2026-12-07T12:00:35Z\ncve,score\n", 0, 0, "want cve,epss,percentile"},
		{"empty", "", 0, 0, "no comment line"},
		{"line too long", head + "CVE-2024-0001,0.5," + strings.Repeat("9", 300) + "\n", 0, 0, "too long"},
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

func TestParseTooManyRows(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("#model_version:v2026.06.15,score_date:2026-12-07T12:00:35Z\ncve,epss,percentile\n")
	for i := range MaxRows + 1 {
		fmt.Fprintf(&b, "CVE-2024-%07d,0.1,0.1\n", i)
	}
	if _, _, err := parse(t, b.String()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err %v", err)
	}
}

func FuzzParse(f *testing.F) {
	if b, err := os.ReadFile(fixture); err == nil {
		f.Add(b)
	}
	f.Add([]byte("#model_version:v2026.06.15,score_date:2026-12-07T12:00:35Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n,,\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		seen := map[string]bool{}
		res, _ := Parse(bytes.NewReader(data), func(s store.EPSSScore) error {
			if seen[s.CVE] || !cvePattern.MatchString(s.CVE) || s.EPSS < 0 || s.EPSS > 1 || s.Percentile < 0 || s.Percentile > 1 {
				t.Fatalf("emitted invalid or duplicate score %+v", s)
			}
			seen[s.CVE] = true
			return nil
		})
		if res.Records != int64(len(seen)) || res.Records+res.Dropped > MaxRows {
			t.Fatalf("result %+v, %d emitted", res, len(seen))
		}
	})
}
