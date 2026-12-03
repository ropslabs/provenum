package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func addFileSeeds(f *testing.F, patterns ...string) {
	f.Helper()
	for _, pattern := range patterns {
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
				b = b[:64<<10]
			}
			f.Add(b)
		}
	}
}

// FuzzParseDpkgStatus: status files come from untrusted container roots. Any
// input must parse or fail cleanly, results must be deterministic, never
// contain not-installed or nameless packages, and warnings stay short.
func FuzzParseDpkgStatus(f *testing.F) {
	addFileSeeds(f, "../../testdata/dpkg/*/status", "../../testdata/rootfs/*/var/lib/dpkg/status")
	for _, s := range []string{
		"Package: a\nStatus: install ok installed\nVersion: 1:2-3\nSource: b (4)\n",
		"Package: a\nStatus: deinstall ok config-files\n", "Package: a\nStatus: purge ok not-installed\n",
		"Package: a\nStatus: x\n", "Status: install ok installed\n", "Package: a\nSource: b (\n", "Package: a\nSource: (1)\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, implicit := range []bool{false, true} {
			var warnings []string
			warnf := func(format string, a ...any) { warnings = append(warnings, fmt.Sprintf(format, a...)) }
			pkgs, err := ParseDpkgStatus(strings.NewReader(string(in)), implicit, warnf)
			again, err2 := ParseDpkgStatus(strings.NewReader(string(in)), implicit, nil)
			if (err == nil) != (err2 == nil) || !reflect.DeepEqual(pkgs, again) {
				t.Fatal("not deterministic")
			}
			for _, w := range warnings {
				if len(w) > 200 {
					t.Fatalf("warning of %d bytes", len(w))
				}
			}
			if err != nil {
				continue
			}
			for _, p := range pkgs {
				if p.Name == "" || p.Status == "not-installed" {
					t.Fatalf("invalid package %+v", p)
				}
				if p.SourceName == "" {
					t.Fatalf("package %q without source name", p.Name)
				}
			}
		}
	})
}

// FuzzParseOSRelease: os-release also comes from untrusted container roots.
func FuzzParseOSRelease(f *testing.F) {
	addFileSeeds(f, "../../testdata/osrelease/*")
	for _, s := range []string{"", "ID=\"", "ID='a'\n", "ID=a\\\nb", "=x\n", "ID=debian\nID_LIKE=\"\"\n", "#x\nNAME=\"a\\\"b\"\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		osr, err := ParseOSRelease(in)
		if err == nil && osr == nil {
			t.Fatal("nil result without error")
		}
	})
}
