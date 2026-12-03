package collect

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

// Container roots are not trusted. These tests pin the bounds that keep a
// hostile root from making the collector read or keep unbounded data.

func TestBoundedReader(t *testing.T) {
	read := func(in string, limit int64) error {
		_, err := io.ReadAll(newBoundedReader(strings.NewReader(in), "status", limit))
		return err
	}
	if err := read("0123456789", 10); err != nil {
		t.Errorf("exactly at the limit: %v", err)
	}
	if err := read("0123456789x", 10); err == nil || !strings.Contains(err.Error(), "status is larger than 10 bytes") {
		t.Errorf("over the limit: %v", err)
	}
}

func TestParseDpkgStatusTooLargeFails(t *testing.T) {
	var sb strings.Builder
	for i := range 100 {
		fmt.Fprintf(&sb, "Package: p%d\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n", i)
	}
	_, err := ParseDpkgStatus(newBoundedReader(strings.NewReader(sb.String()), dpkgStatusPath, 512), false, nil)
	if err == nil || !strings.Contains(err.Error(), "larger than 512 bytes") {
		t.Fatalf("a truncated status file must fail, not yield a partial list: %v", err)
	}
}

func TestFileIndexLimits(t *testing.T) {
	list := strings.Repeat("/usr/lib/x\n", 3) // 33 bytes
	fsys := fstest.MapFS{
		"var/lib/dpkg/info/a.list": {Data: []byte(list)},
		"var/lib/dpkg/info/b.list": {Data: []byte(list)},
	}
	entries, err := fsys.ReadDir("var/lib/dpkg/info")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		maxList, maxTotal int64
		want              string
	}{
		{100, 100, ""},
		{20, 100, "a.list: larger than 20 bytes"},
		{100, 50, "larger than 50 bytes in total"},
	} {
		ix := &FileIndex{owners: map[string]int{}, maxList: tt.maxList, maxTotal: tt.maxTotal}
		_, err := ix.build(fsys, "var/lib/dpkg/info", entries, nil, func(string, ...any) {})
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%+v: %v", tt, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%+v: got %v, want %q", tt, err, tt.want)
		}
	}
}

func TestDpkgWarningsClipUntrustedNames(t *testing.T) {
	long := strings.Repeat("n", 5000)
	in := "Package: " + long + "\nStatus: broken\n\nPackage: " + long + "\nVersion: 1\n"
	var warnings []string
	_, err := ParseDpkgStatus(strings.NewReader(in), false, func(f string, a ...any) {
		warnings = append(warnings, fmt.Sprintf(f, a...))
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings: %d", len(warnings))
	}
	for _, w := range warnings {
		if len(w) > 200 {
			t.Errorf("warning carries %d bytes of untrusted input", len(w))
		}
	}
}

// ParseRaw hands aptsources slices into reused buffers. Everything stored must
// be a copy: interleave the installed packages with thousands of others and
// with lines longer than the 64 KiB read buffer, then check what was kept.
func TestAptListsStoreCopiesAcrossBufferReuse(t *testing.T) {
	var pk bytes.Buffer
	filler := strings.Repeat("z", 70<<10)
	installed := []model.Package{
		{Name: "libc6", Arch: "amd64", Status: "installed"},
		{Name: "openssl", Arch: "amd64", Status: "installed"},
		{Name: "bash", Arch: "amd64", Status: "installed"},
	}
	for i := range 3000 {
		switch i {
		case 7:
			pk.WriteString("Package: libc6\nVersion: 2.36-9+deb12u14\nArchitecture: amd64\nDescription: " + filler + "\n\n")
		case 1500:
			pk.WriteString("Package: openssl\nArchitecture: amd64\nFiller: " + filler + "\nVersion: 3.0.22-1~deb12u2\n\n")
		case 2999:
			pk.WriteString("Package: bash\nVersion: 5.2.15-2+b13\nArchitecture: amd64\n\n")
		default:
			fmt.Fprintf(&pk, "Package: other%d\nVersion: 9.%d\nArchitecture: amd64\nDescription: %s\n\n", i, i, filler[:i%200])
		}
	}
	fsys := fstest.MapFS{
		"var/lib/apt/lists/deb.example_debian_dists_bookworm_Release":                    {Data: []byte("Origin: Debian\nSuite: stable\nCodename: bookworm\n")},
		"var/lib/apt/lists/deb.example_debian_dists_bookworm_main_binary-amd64_Packages": {Data: pk.Bytes()},
	}
	_, avail, err := ReadAptLists(context.Background(), fsys, installed, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"libc6": "2.36-9+deb12u14", "openssl": "3.0.22-1~deb12u2", "bash": "5.2.15-2+b13"}
	if len(avail) != len(want) {
		t.Fatalf("available: %+v", avail)
	}
	for _, a := range avail {
		if len(a.Versions) != 1 || a.Versions[0].Version != want[a.Name] || a.Arch != "amd64" {
			t.Errorf("%s: %+v, want version %s", a.Name, a, want[a.Name])
		}
	}
}
