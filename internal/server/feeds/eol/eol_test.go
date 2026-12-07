package eol

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

const fixture = "../../../../testdata/feeds/endoflife/products-full-excerpt.json"

func parse(t *testing.T, data string) ([]store.EOLRelease, Result, error) {
	t.Helper()
	var got []store.EOLRelease
	res, err := Parse(strings.NewReader(data), func(r store.EOLRelease) error {
		got = append(got, r)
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
	if res.SchemaVersion != "1.2.1" || res.Products != 3 || res.Records != 11 || res.Dropped != 0 || len(got) != 11 {
		t.Fatalf("result %+v, %d releases", res, len(got))
	}
	byKey := map[string]store.EOLRelease{}
	for _, r := range got {
		byKey[r.Product+" "+r.Release] = r
	}
	// Values as on endoflife.date on 2026-12-07.
	for _, want := range []store.EOLRelease{
		{Product: "debian", Release: "12", Codename: "Bookworm", ReleaseDate: "2023-06-10", EOASFrom: "2026-07-11",
			EOLFrom: "2028-06-30", EOESFrom: "2033-06-30", Maintained: true, Latest: byKey["debian 12"].Latest},
		{Product: "debian", Release: "11", Codename: "Bullseye", ReleaseDate: byKey["debian 11"].ReleaseDate, EOASFrom: "2024-08-14",
			EOLFrom: "2026-08-31", EOL: true, EOESFrom: "2031-06-30", Maintained: byKey["debian 11"].Maintained, Latest: byKey["debian 11"].Latest},
		{Product: "nginx", Release: "1.29", ReleaseDate: byKey["nginx 1.29"].ReleaseDate, EOLFrom: "2026-05-13", EOL: true,
			Maintained: byKey["nginx 1.29"].Maintained, Latest: byKey["nginx 1.29"].Latest},
	} {
		if g := byKey[want.Product+" "+want.Release]; g != want {
			t.Errorf("%s %s\n got %+v\nwant %+v", want.Product, want.Release, g, want)
		}
	}
	if g := byKey["ubuntu 24.04"]; g.Codename != "Noble Numbat" || !g.LTS || g.EOLFrom != "2029-05-31" || g.EOESFrom != "2034-04-25" {
		t.Errorf("ubuntu 24.04: %+v", g)
	}
	if g := byKey["debian 12"]; g.Latest == "" || g.ReleaseDate == "" {
		t.Errorf("debian 12 without latest or release date: %+v", g)
	}
}

func TestParse(t *testing.T) {
	rel := func(fields string) string {
		return `{"name":"1","isLts":false,"isEol":false,"isMaintained":true` + fields + `}`
	}
	doc := func(total int, releases ...string) string {
		return fmt.Sprintf(`{"schema_version":"1.2.1","generated_at":"x","total":%d,"result":[{"name":"p","label":"P","releases":[%s]}]}`,
			total, strings.Join(releases, ","))
	}
	for _, tc := range []struct {
		name    string
		data    string
		records int64
		dropped int64
		err     string
	}{
		{"one release, unknown fields ignored", doc(1, rel(`,"eolFrom":"2026-01-01","new":{"x":[1]}`)), 1, 0, ""},
		{"nulls are empty", doc(1, rel(`,"codename":null,"eolFrom":null,"latest":null`)), 1, 0, ""},
		{"no total is accepted", `{"schema_version":"1.0","result":[{"name":"p","releases":[` + rel("") + `]}]}`, 1, 0, ""},
		{"duplicate release dropped", doc(1, rel(""), rel("")), 1, 1, ""},
		{"missing isEol dropped", doc(1, rel(""), `{"name":"2","isLts":false,"isMaintained":true}`), 1, 1, ""},
		{"invalid date dropped", doc(1, rel(""), `{"name":"2","isLts":false,"isEol":true,"isMaintained":false,"eolFrom":"31.12.2026"}`), 1, 1, ""},
		{"wrong type dropped", doc(1, rel(""), `{"name":2,"isLts":false,"isEol":true,"isMaintained":false}`), 1, 1, ""},
		{"empty name dropped", doc(1, rel(""), `{"name":"","isLts":false,"isEol":true,"isMaintained":false}`), 1, 1, ""},
		{"control character dropped", doc(1, rel(""), `{"name":"2","codename":"a\u001b[31m","isLts":false,"isEol":true,"isMaintained":false}`), 1, 1, ""},
		{"invalid product name dropped", `{"schema_version":"1.2.1","total":1,"result":[{"name":"../p","releases":[` + rel("") + `]}]}`, 0, 1, ""},
		{"product twice dropped", `{"schema_version":"1.2.1","total":2,"result":[{"name":"p","releases":[` + rel("") + `]},{"name":"p","releases":[` + rel("") + `]}]}`, 1, 1, ""},
		{"total mismatch: truncated", doc(2, rel("")), 1, 0, "says 2 products but contains 1"},
		{"schema 2 refused", `{"schema_version":"2.0.0","result":[]}`, 0, 0, "only 1.x"},
		{"no schema version", `{"result":[]}`, 0, 0, "no schema_version"},
		{"no result", `{"schema_version":"1.2.1"}`, 0, 0, "no result list"},
		{"result twice", `{"schema_version":"1.2.1","result":[],"result":[]}`, 0, 0, "listed twice"},
		{"truncated JSON", doc(1, rel(""))[:60], 0, 0, "unexpected"},
		{"not an object", `[]`, 0, 0, "want"},
		{"trailing data", `{"schema_version":"1.2.1","result":[]} {}`, 0, 0, "data after"},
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

func TestParseLimits(t *testing.T) {
	var b bytes.Buffer
	b.WriteString(`{"schema_version":"1.2.1","result":[`)
	for i := range MaxProducts + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"p%d","releases":[]}`, i)
	}
	b.WriteString(`]}`)
	if _, _, err := parse(t, b.String()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("products: err %v", err)
	}

	b.Reset()
	b.WriteString(`{"schema_version":"1.2.1","result":[{"name":"p","releases":[`)
	for i := range MaxReleases + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{}`)
	}
	b.WriteString(`]}]}`)
	if _, _, err := parse(t, b.String()); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("releases: err %v", err)
	}
}

func FuzzParse(f *testing.F) {
	if b, err := os.ReadFile(fixture); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"schema_version":"1.2.1","total":1,"result":[{"name":"p","releases":[{"name":"1","isLts":false,"isEol":true,"isMaintained":false,"eolFrom":"2024-02-29"}]}]}`))
	f.Add([]byte(`{"schema_version":"1.0","result":[{"name":"p","releases":[{},{"name":"x"}]},{"name":1}],"x":{"y":[[[]]]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		seen := map[string]bool{}
		res, _ := Parse(bytes.NewReader(data), func(r store.EOLRelease) error {
			key := r.Product + "\x00" + r.Release
			if seen[key] || !productPattern.MatchString(r.Product) || r.Release == "" || !text(r.Release) ||
				!text(r.Codename) || !text(r.Latest) {
				t.Fatalf("emitted invalid or duplicate release %+v", r)
			}
			seen[key] = true
			return nil
		})
		if res.Records != int64(len(seen)) || res.Records+res.Dropped > MaxReleases+MaxProducts || res.Products > MaxProducts {
			t.Fatalf("result %+v, %d emitted", res, len(seen))
		}
	})
}
