package deb822

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func parseAll(t *testing.T, in string, fields []string) []Paragraph {
	t.Helper()
	var out []Paragraph
	if err := Parse(strings.NewReader(in), fields, func(p Paragraph) error {
		out = append(out, p)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParse(t *testing.T) {
	in := "Package: libc6\n" +
		"Status: install ok installed\n" +
		"Description: GNU C Library\n" +
		" Contains the standard libraries.\n" +
		" .\n" +
		"\n\n" +
		"package: gcc-12-base\r\n" +
		"SOURCE: gcc-12 (12.2.0-14)\r\n" +
		"Version: 12.2.0-14\r\n" // no trailing blank line
	got := parseAll(t, in, nil)
	want := []Paragraph{
		{"package": "libc6", "status": "install ok installed", "description": "GNU C Library\nContains the standard libraries.\n."},
		{"package": "gcc-12-base", "source": "gcc-12 (12.2.0-14)", "version": "12.2.0-14"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
	if got[1].Get("Source") != "gcc-12 (12.2.0-14)" {
		t.Fatal("Get should be case-insensitive")
	}
}

func TestParseFieldFilter(t *testing.T) {
	in := "Package: a\nDescription: x\n more\nVersion: 1\n\nPackage: b\nDepends: c\n"
	got := parseAll(t, in, []string{"Package", "version"})
	want := []Paragraph{{"package": "a", "version": "1"}, {"package": "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
}

func TestParseFilteredParagraphStillReported(t *testing.T) {
	// A paragraph whose fields are all filtered out is still a paragraph.
	got := parseAll(t, "Depends: x\n\nPackage: b\n", []string{"package"})
	if len(got) != 2 || len(got[0]) != 0 {
		t.Fatalf("got %#v", got)
	}
}

func TestParseCommentsAndBlankPadding(t *testing.T) {
	got := parseAll(t, "\n\n# comment\nTypes: deb\n\n   \n", nil)
	if len(got) != 1 || got[0]["types"] != "deb" {
		t.Fatalf("got %#v", got)
	}
}

func TestParseErrors(t *testing.T) {
	for name, in := range map[string]string{
		"continuation first": " orphan\n",
		"no colon":           "Package libc6\n",
		"empty key":          ": value\n",
	} {
		t.Run(name, func(t *testing.T) {
			err := Parse(strings.NewReader(in), nil, func(Paragraph) error { return nil })
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), "libc6") || strings.Contains(err.Error(), "orphan") {
				t.Fatalf("error leaks file content: %v", err)
			}
		})
	}
}

func TestParseLongLine(t *testing.T) {
	long := "Package: a\nDepends: " + strings.Repeat("x", 200<<10) + "\n"
	got := parseAll(t, long, nil)
	if len(got[0]["depends"]) != 200<<10 {
		t.Fatalf("long line truncated: %d", len(got[0]["depends"]))
	}
	tooLong := "Package: " + strings.Repeat("x", maxLine+1) + "\n"
	err := Parse(strings.NewReader(tooLong), nil, func(Paragraph) error { return nil })
	if !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("got %v", err)
	}
}

func TestParseCallbackError(t *testing.T) {
	stop := errors.New("stop")
	err := Parse(strings.NewReader("A: 1\n\nA: 2\n"), nil, func(Paragraph) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("got %v", err)
	}
}

func TestParseContinuationOfFilteredField(t *testing.T) {
	got := parseAll(t, "Package: a\nDescription: x\n continued\nVersion: 1\n", []string{"package", "version"})
	if got[0]["package"] != "a" || got[0]["version"] != "1" || len(got[0]) != 2 {
		t.Fatalf("got %#v", got)
	}
}

func TestParseRaw(t *testing.T) {
	in := "Package: a\nversion: 1.0\nDescription: x\n more\nArchitecture: amd64\n\n" +
		"Package: b\nArchitecture: all\nMulti-Line: x\n\n" +
		"Package: c\nVersion: 2\nVersion: 3\n"
	type rec struct{ pkg, ver, arch string }
	var got []rec
	var nilVersion []bool
	err := ParseRaw(strings.NewReader(in), []string{"Package", "Version", "Architecture"}, func(p RawParagraph) error {
		got = append(got, rec{string(p[0]), string(p[1]), string(p[2])})
		nilVersion = append(nilVersion, p[1] == nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []rec{{"a", "1.0", "amd64"}, {"b", "", "all"}, {"c", "3", ""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(nilVersion, []bool{false, true, false}) {
		t.Errorf("missing fields must be nil: %v", nilVersion)
	}
}

func TestParseRawContinuation(t *testing.T) {
	in := "Package: a\nDescription: first\n second\n third\nVersion: 1\n"
	err := ParseRaw(strings.NewReader(in), []string{"Description", "Version"}, func(p RawParagraph) error {
		if string(p[0]) != "first\nsecond\nthird" || string(p[1]) != "1" {
			t.Errorf("got %q %q", p[0], p[1])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestParseRawNeedsFields(t *testing.T) {
	if err := ParseRaw(strings.NewReader("A: b\n"), nil, func(RawParagraph) error { return nil }); err == nil {
		t.Fatal("expected an error for nil fields")
	}
}

// Values must survive the buffer refills that happen between the lines of
// one paragraph (lines longer than the 64 KiB reader buffer force them).
func TestParseRawValuesAcrossBufferRefills(t *testing.T) {
	long := strings.Repeat("y", 100<<10)
	in := "Package: a\nFiller: " + long + "\nVersion: " + long + "\nArchitecture: amd64\n"
	err := ParseRaw(strings.NewReader(in), []string{"Package", "Version", "Architecture"}, func(p RawParagraph) error {
		if string(p[0]) != "a" || string(p[1]) != long || string(p[2]) != "amd64" {
			t.Errorf("values corrupted: %q %d %q", p[0], len(p[1]), p[2])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestParseCaseInsensitiveFilterWithoutAllocatingKeys(t *testing.T) {
	var got Paragraph
	err := Parse(strings.NewReader("PACKAGE: a\nversion: 1\n"), []string{"Package", "Version"}, func(p Paragraph) error {
		got = p
		return nil
	})
	if err != nil || got.Get("package") != "a" || got.Get("VERSION") != "1" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func BenchmarkParseRawSkippedFields(b *testing.B) {
	var sb strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&sb, "Package: p%d\nVersion: 1.%d\nArchitecture: amd64\nDescription: d\n x\nSHA256: %064d\n\n", i, i, i)
	}
	in := sb.String()
	fields := []string{"Package", "Version", "Architecture"}
	b.ReportAllocs()
	for b.Loop() {
		_ = ParseRaw(strings.NewReader(in), fields, func(RawParagraph) error { return nil })
	}
}
