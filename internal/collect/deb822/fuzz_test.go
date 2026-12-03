package deb822

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Seeds: real fixtures plus edge cases. `go test` runs the seeds; run the
// fuzzers with `make fuzz` (or go test -fuzz=FuzzParseRawMatchesParse ...).
func addSeeds(f *testing.F) {
	f.Helper()
	for _, pattern := range []string{
		"../../../testdata/dpkg/*/status",
		"../../../testdata/rootfs/*/var/lib/dpkg/status",
		"../../../testdata/rootfs/*/var/lib/apt/lists/*Release",
	} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			f.Fatal(err)
		}
		for _, p := range files {
			b, err := os.ReadFile(p)
			if err != nil {
				f.Fatal(err)
			}
			if len(b) > 64<<10 {
				b = b[:64<<10] // seeds stay small; the fuzzer mutates from there
			}
			f.Add(b)
		}
	}
	for _, s := range []string{
		"", "\n\n\n", "A: b", "A: b\n c\n\td\n\nB: e\n", " x\n", ":\n", "#c\nA: b\n",
		"Package: a\r\nVersion: 1\r\n\r\n", "PACKAGE: a\nversion: 1\nVersion: 2\n",
		"Description: a\n .\n b\n", "A:\n", "Package: " + strings.Repeat("x", 70<<10) + "\n",
	} {
		f.Add([]byte(s))
	}
}

// FuzzParse: any input either parses or returns an error; it never panics,
// and error messages never carry file contents.
func FuzzParse(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		err := Parse(strings.NewReader(string(in)), nil, func(p Paragraph) error {
			for k := range p {
				if k != strings.ToLower(k) {
					t.Fatalf("field name %q not lower-cased", k)
				}
			}
			return nil
		})
		if err != nil && len(err.Error()) > 120 {
			t.Fatalf("error message too long, may carry input: %q", err.Error())
		}
	})
}

// FuzzParseRawMatchesParse: the zero-copy ParseRaw must see exactly the same
// paragraphs and values as Parse, for any input.
func FuzzParseRawMatchesParse(f *testing.F) {
	addSeeds(f)
	fields := []string{"Package", "Version", "Architecture", "Description", "Status"}
	f.Fuzz(func(t *testing.T, in []byte) {
		var viaParse []Paragraph
		errParse := Parse(strings.NewReader(string(in)), fields, func(p Paragraph) error {
			viaParse = append(viaParse, p)
			return nil
		})
		var viaRaw [][]string
		errRaw := ParseRaw(strings.NewReader(string(in)), fields, func(p RawParagraph) error {
			vals := make([]string, len(p))
			for i, v := range p {
				vals[i] = string(v) // copy: the slices are only valid during the callback
			}
			viaRaw = append(viaRaw, vals)
			return nil
		})
		if (errParse == nil) != (errRaw == nil) {
			t.Fatalf("errors differ: Parse %v, ParseRaw %v", errParse, errRaw)
		}
		if errParse != nil {
			return
		}
		if len(viaParse) != len(viaRaw) {
			t.Fatalf("paragraphs: Parse %d, ParseRaw %d", len(viaParse), len(viaRaw))
		}
		for i, p := range viaParse {
			for j, name := range fields {
				if got, want := viaRaw[i][j], p.Get(name); got != want {
					t.Fatalf("paragraph %d field %s: ParseRaw %q, Parse %q", i, name, got, want)
				}
			}
		}
	})
}
