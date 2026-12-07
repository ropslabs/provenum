package collect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ropslabs/provenum/internal/model"
)

func findPkg(pkgs []model.Package, name, arch string) (model.Package, bool) {
	for _, p := range pkgs {
		if p.Name == name && p.Arch == arch {
			return p, true
		}
	}
	return model.Package{}, false
}

func TestDpkgFixtures(t *testing.T) {
	tests := []struct {
		root  string
		count int // `dpkg-query -W | wc -l` recorded when the fixture was built
		want  []model.Package
	}{
		{
			root: "debian-12", count: 133,
			want: []model.Package{
				{Name: "libc6", Arch: "amd64", Version: "2.36-9+deb12u14", SourceName: "glibc", SourceVersion: "2.36-9+deb12u14", Status: "installed", Want: "install"},
				{Name: "libc6", Arch: "i386", Version: "2.36-9+deb12u14", SourceName: "glibc", SourceVersion: "2.36-9+deb12u14", Status: "installed", Want: "install"},
				// binNMU: binary version has +b1, Source carries the source version (with epoch).
				{Name: "libcap2", Arch: "amd64", Version: "1:2.66-4+deb12u3+b1", SourceName: "libcap2", SourceVersion: "1:2.66-4+deb12u3", Status: "installed", Want: "install"},
				{Name: "bsdutils", Arch: "amd64", Version: "1:2.38.1-5+deb12u3", SourceName: "util-linux", SourceVersion: "2.38.1-5+deb12u3", Status: "installed", Want: "install"},
				{Name: "openssl", Arch: "amd64", Version: "3.0.22-1~deb12u2", SourceName: "openssl", SourceVersion: "3.0.22-1~deb12u2", Status: "installed", Want: "install"},
				// removed but not purged: counted by dpkg-query -W, matcher ignores it later.
				{Name: "cron", Arch: "amd64", Version: "3.0pl1-162", SourceName: "cron", SourceVersion: "3.0pl1-162", Status: "config-files", Want: "deinstall"},
			},
		},
		{
			root: "ubuntu-24.04", count: 123,
			want: []model.Package{
				{Name: "libssl3t64", Arch: "amd64", Version: "3.0.13-0ubuntu3.17", SourceName: "openssl", SourceVersion: "3.0.13-0ubuntu3.17", Status: "installed", Want: "install"},
				// Real data: the binary carries an epoch the Source field does not
				// (same for bsdutils/util-linux). Recorded as-is; the matcher (M3) must
				// compare source versions with this in mind.
				{Name: "libbpf1", Arch: "amd64", Version: "1:1.3.0-2build2", SourceName: "libbpf", SourceVersion: "1.3.0-2build2", Status: "installed", Want: "install"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.root, func(t *testing.T) {
			run := &Run{}
			res, err := DpkgCollector{Root: openFixtureRoot(t, tt.root)}.Collect(context.Background(), run)
			if err != nil {
				t.Fatal(err)
			}
			pkgs := as[*DpkgResult](t, res).Packages
			if len(pkgs) != tt.count {
				t.Errorf("got %d packages, dpkg-query -W listed %d", len(pkgs), tt.count)
			}
			for _, w := range tt.want {
				got, ok := findPkg(pkgs, w.Name, w.Arch)
				if !ok {
					t.Errorf("missing %s:%s", w.Name, w.Arch)
					continue
				}
				if got != w {
					t.Errorf("got  %+v\nwant %+v", got, w)
				}
			}
			for i := 1; i < len(pkgs); i++ {
				a, b := pkgs[i-1], pkgs[i]
				if a.Name > b.Name || (a.Name == b.Name && a.Arch >= b.Arch) {
					t.Fatalf("not sorted/unique at %d: %s %s", i, pkgs[i-1].Ref(), pkgs[i].Ref())
				}
			}
			if w := run.warnings(); len(w) != 0 {
				t.Errorf("warnings: %v", w)
			}
			var s model.Snapshot
			res.Apply(&s)
			if len(s.Packages) != tt.count {
				t.Error("Apply did not set packages")
			}
		})
	}
}

// TestDpkgSourceEpochFixture pins that Source versions are recorded exactly as
// dpkg wrote them, including the real cases where the Source version lacks the
// binary's epoch. The M3 matcher reconstructs or flags them (see SOURCE.md).
func TestDpkgSourceEpochFixture(t *testing.T) {
	f, err := os.Open("../../testdata/dpkg/source-epoch/status")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got, err := ParseDpkgStatus(f, false, t.Errorf)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Package{ // sorted by name, as ParseDpkgStatus returns them
		{Name: "bsdutils", Arch: "amd64", Version: "1:2.38.1-5+deb12u3", SourceName: "util-linux", SourceVersion: "2.38.1-5+deb12u3", Status: "installed", Want: "install"},
		{Name: "libbpf1", Arch: "amd64", Version: "1:1.3.0-2build2", SourceName: "libbpf", SourceVersion: "1.3.0-2build2", Status: "installed", Want: "install"},
		{Name: "libcap2", Arch: "amd64", Version: "1:2.66-4+deb12u3+b1", SourceName: "libcap2", SourceVersion: "1:2.66-4+deb12u3", Status: "installed", Want: "install"},
		{Name: "linux-image-6.1.0-57-amd64", Arch: "amd64", Version: "6.1.192-3", SourceName: "linux-signed-amd64", SourceVersion: "6.1.192+3", Status: "installed", Want: "install"},
		// "Source: zlib" without a version: the source version is the
		// binary version, epoch included (deb-control(5)).
		{Name: "zlib1g", Arch: "amd64", Version: "1:1.2.13.dfsg-1", SourceName: "zlib", SourceVersion: "1:1.2.13.dfsg-1", Status: "installed", Want: "install"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d packages, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("package %d:\n got  %+v\n want %+v", i, got[i], want[i])
		}
	}
}

func TestParseDpkgStatusEdgeCases(t *testing.T) {
	in := strings.Join([]string{
		"Package: purged\nStatus: purge ok not-installed\nArchitecture: amd64",
		"Package: held\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.0-1",
		"Package: broken\nStatus: install reinstreq half-installed\nArchitecture: amd64\nVersion: 2.0",
		"Status: install ok installed\nVersion: 1", // no Package
		"Package: badstatus\nStatus: install ok\nVersion: 1",
		"Package: nostatus\nVersion: 1",
		"Package: weird-source\nStatus: install ok installed\nArchitecture: all\nVersion: 3\nSource: src (unterminated",
	}, "\n\n") + "\n"
	var warns []string
	pkgs, err := ParseDpkgStatus(strings.NewReader(in), false, func(f string, _ ...any) { warns = append(warns, f) })
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 3 {
		t.Fatalf("got %+v", pkgs)
	}
	if p, _ := findPkg(pkgs, "held", "amd64"); p.Want != "hold" || p.Status != "installed" {
		t.Errorf("held: %+v", p)
	}
	if p, _ := findPkg(pkgs, "broken", "amd64"); p.Status != "half-installed" {
		t.Errorf("broken: %+v", p)
	}
	if p, _ := findPkg(pkgs, "weird-source", "all"); p.SourceName != "src" || p.SourceVersion != "3" {
		t.Errorf("weird-source: %+v", p)
	}
	if len(warns) != 3 {
		t.Errorf("warnings: %v", warns)
	}
	if _, err := ParseDpkgStatus(strings.NewReader(" bad\n"), false, nil); err == nil {
		t.Error("expected parse error")
	}
}

func TestReadDpkgVariants(t *testing.T) {
	distroless := fstest.MapFS{
		"var/lib/dpkg/status.d/base-files":         {Data: []byte("Package: base-files\nVersion: 12.4+deb12u5\nArchitecture: amd64\n")},
		"var/lib/dpkg/status.d/libssl3":            {Data: []byte("Package: libssl3\nSource: openssl\nVersion: 3.0.15-1~deb12u1\nArchitecture: amd64\n")},
		"var/lib/dpkg/status.d/libssl3.md5sums":    {Data: []byte("abc  usr/lib/x\n")},
		"var/lib/dpkg/status.d/subdir/placeholder": {Data: []byte("")},
	}
	pkgs, err := ReadDpkg(distroless, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 || pkgs[1].SourceName != "openssl" || pkgs[1].Status != "installed" {
		t.Fatalf("distroless: %+v", pkgs)
	}

	_, err = DpkgCollector{Root: fstest.MapFS{"etc/os-release": {Data: []byte("ID=alpine\n")}}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("no dpkg: %v", err)
	}
	_, err = ReadDpkg(fstest.MapFS{"var/lib/dpkg/info/x.list": {Data: []byte("/x\n")}}, nil)
	if err == nil || errors.Is(err, ErrNoDpkg) {
		t.Fatalf("missing status with dpkg dir must fail, got %v", err)
	}
	_, err = DpkgCollector{Root: fstest.MapFS{"var/lib/dpkg/status": {Data: []byte(" broken\n")}}}.Collect(context.Background(), &Run{})
	if err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("corrupt status must fail: %v", err)
	}
}

func TestFileIndexFixtures(t *testing.T) {
	tests := []struct {
		root  string
		path  string
		owner string
	}{
		// Debian 12 registers /sbin/agetty; processes report /usr/sbin/agetty.
		{"debian-12", "/usr/sbin/agetty", "util-linux:amd64"},
		{"debian-12", "/sbin/agetty", "util-linux:amd64"},
		// Ubuntu 24.04 registers /usr/sbin/agetty; units may say /sbin/agetty.
		{"ubuntu-24.04", "/sbin/agetty", "util-linux:amd64"},
		{"ubuntu-24.04", "/usr/sbin/agetty", "util-linux:amd64"},
		{"debian-12", "/usr/lib/x86_64-linux-gnu/libssl.so.3", "libssl3:amd64"},
		{"ubuntu-24.04", "/usr/lib/x86_64-linux-gnu/libssl.so.3", "libssl3t64:amd64"},
		{"debian-12", "/usr/sbin/nginx", "nginx:amd64"},
		{"debian-12", "/lib/i386-linux-gnu/libc.so.6", "libc6:i386"},
		{"debian-12", "/usr/lib/x86_64-linux-gnu/libc.so.6", "libc6:amd64"},
		{"debian-12", "/boot/vmlinuz-6.1.0-57-amd64", "linux-image-6.1.0-57-amd64:amd64"},
	}
	idx := map[string]*FileIndex{}
	for _, tt := range tests {
		ix := idx[tt.root]
		if ix == nil {
			fsys := openFixtureRoot(t, tt.root)
			pkgs, err := ReadDpkg(fsys, nil)
			if err != nil {
				t.Fatal(err)
			}
			run := &Run{results: map[string]Result{"dpkg": &DpkgResult{Packages: pkgs}}}
			res, err := DpkgFilesCollector{Root: fsys}.Collect(context.Background(), run)
			if err != nil {
				t.Fatal(err)
			}
			ix = as[*DpkgFilesResult](t, res).Index
			idx[tt.root] = ix
			if w := run.warnings(); len(w) > 0 {
				t.Errorf("warnings: %v", w)
			}
			res.Apply(&model.Snapshot{})
		}
		got, ok := ix.Owner(tt.path)
		if !ok || got != tt.owner {
			t.Errorf("%s: Owner(%s) = %q, %v; want %q", tt.root, tt.path, got, ok, tt.owner)
		}
	}
	if _, ok := idx["debian-12"].Owner("/usr/local/bin/custom"); ok {
		t.Error("unowned path reported as owned")
	}
	if idx["debian-12"].Len() < 1000 {
		t.Errorf("index suspiciously small: %d", idx["debian-12"].Len())
	}
}

func TestFileIndexOwnershipRules(t *testing.T) {
	fsys := fstest.MapFS{
		"var/lib/dpkg/info/aaa-removed.list": {Data: []byte("/.\n/etc/shared.conf\n")},
		"var/lib/dpkg/info/zzz-active.list":  {Data: []byte("/.\n/etc/shared.conf\n/usr/bin/tool\n")},
		"var/lib/dpkg/info/libx:amd64.list":  {Data: []byte("/usr/lib/libx.so.1\n")},
		"var/lib/dpkg/info/orphan.list":      {Data: []byte("/opt/orphan\n")},
		"var/lib/dpkg/info/notes.txt":        {Data: []byte("ignored")},
		// no merged-/usr symlinks: /bin and /usr/bin are different paths
	}
	pkgs := []model.Package{
		{Name: "aaa-removed", Arch: "amd64", Status: "config-files"},
		{Name: "zzz-active", Arch: "all", Status: "installed"},
		{Name: "libx", Arch: "amd64", Status: "installed"},
	}
	var warns []string
	ix, err := BuildFileIndex(fsys, pkgs, func(f string, _ ...any) { warns = append(warns, f) })
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := ix.Owner("/etc/shared.conf"); o != "zzz-active:all" {
		t.Errorf("installed package must win over config-files package, got %q", o)
	}
	if o, _ := ix.Owner("/usr/lib/libx.so.1"); o != "libx:amd64" {
		t.Errorf("qualified list: %q", o)
	}
	if o, _ := ix.Owner("/opt/orphan"); o != "orphan" {
		t.Errorf("orphan: %q", o)
	}
	if _, ok := ix.Owner("/bin/tool"); ok {
		t.Error("/bin must not alias /usr/bin without merged-/usr symlinks")
	}
	if _, ok := ix.Owner("/"); ok {
		t.Error("root dir must not be indexed")
	}
	if len(warns) != 1 {
		t.Errorf("warnings: %v", warns)
	}

	// Without dpkg data: bare names and a warning.
	warns = nil
	ix, err = BuildFileIndex(fsys, nil, func(f string, _ ...any) { warns = append(warns, f) })
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := ix.Owner("/usr/bin/tool"); o != "zzz-active" || len(warns) != 1 {
		t.Errorf("owner %q warnings %v", o, warns)
	}

	var nilIx *FileIndex
	if _, ok := nilIx.Owner("/x"); ok || nilIx.Len() != 0 {
		t.Error("nil index must be empty")
	}
}

func TestDpkgFilesCollectorErrors(t *testing.T) {
	_, err := DpkgFilesCollector{Root: fstest.MapFS{}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("no dpkg dir: %v", err)
	}
	_, err = DpkgFilesCollector{Root: fstest.MapFS{"var/lib/dpkg/status": {Data: []byte("")}}}.Collect(context.Background(), &Run{})
	if err == nil || errors.Is(err, ErrUnsupported) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing info dir must fail: %v", err)
	}
}
