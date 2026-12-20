package collect

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"maps"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

func collectApt(t *testing.T, root string) (*aptResult, []string) {
	t.Helper()
	fsys := openFixtureRoot(t, root)
	pkgs, err := ReadDpkg(fsys, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := &Run{results: map[string]Result{"dpkg": &DpkgResult{Packages: pkgs}}}
	res, err := AptSourcesCollector{Root: fsys}.Collect(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	return as[*aptResult](t, res), run.warnings()
}

func findAvail(av []model.AvailablePackage, name, arch string) *model.AvailablePackage {
	for i := range av {
		if av[i].Name == name && av[i].Arch == arch {
			return &av[i]
		}
	}
	return nil
}

func findList(lists []model.AptList, id string) *model.AptList {
	for i := range lists {
		if lists[i].ID == id {
			return &lists[i]
		}
	}
	return nil
}

func TestAptSourcesDebian12(t *testing.T) {
	r, warns := collectApt(t, "debian-12")
	if len(warns) != 0 {
		t.Errorf("warnings: %v", warns)
	}
	if len(r.lists) != 6 {
		t.Fatalf("lists: %d", len(r.lists))
	}
	sec := findList(r.lists, "deb.debian.org_debian-security_dists_bookworm-security_main_binary-amd64")
	if sec == nil {
		t.Fatal("security list missing")
	}
	if sec.Origin != "Debian" || sec.Codename != "bookworm-security" || sec.Suite != "oldstable-security" || sec.Component != "main" || sec.Architecture != "amd64" {
		t.Errorf("security list: %+v", sec)
	}
	if sec.ReleaseDate == nil || sec.ValidUntil == nil || sec.ModifiedAt.IsZero() {
		t.Errorf("dates missing: %+v", sec)
	}
	if want := time.Date(2026, 12, 8, 19, 40, 0, 0, time.UTC); !sec.ValidUntil.Equal(want) {
		t.Errorf("valid until %v", sec.ValidUntil)
	}

	ossl := findAvail(r.available, "openssl", "amd64")
	if ossl == nil || len(ossl.Versions) == 0 {
		t.Fatalf("openssl: %+v", ossl)
	}
	// Newest first; the security archive carries the newest version.
	for i := 1; i < len(ossl.Versions); i++ {
		if debVersionLess(ossl.Versions[i-1].Version, ossl.Versions[i].Version) {
			t.Errorf("versions not newest-first: %+v", ossl.Versions)
		}
	}
	if !strings.Contains(strings.Join(ossl.Versions[0].Lists, ","), "debian-security") {
		t.Errorf("newest openssl should come from security: %+v", ossl.Versions)
	}
	// Multi-arch: i386 libc6 is matched against i386 lists only.
	if l := findAvail(r.available, "libc6", "i386"); l == nil || !strings.Contains(l.Versions[0].Lists[0], "binary-i386") {
		t.Errorf("libc6:i386: %+v", l)
	}
	// Removed (config-files) packages are not looked up.
	if findAvail(r.available, "cron", "amd64") != nil {
		t.Error("config-files package should be skipped")
	}

	var s model.Snapshot
	r.Apply(&s)
	if len(s.AptLists) != 6 || len(s.Available) == 0 {
		t.Error("Apply")
	}
}

func TestAptSourcesUbuntuBackportsNotAutomatic(t *testing.T) {
	r, _ := collectApt(t, "ubuntu-24.04")
	bp := findList(r.lists, "archive.ubuntu.com_ubuntu_dists_noble-backports_main_binary-amd64")
	if bp == nil || !bp.NotAutomatic || !bp.ButAutomaticUpgrades || bp.Suite != "noble-backports" {
		t.Fatalf("backports: %+v", bp)
	}
	// apt's space-padded hour: "Tue, 01 Dec 2026  9:58:29 UTC"
	if want := time.Date(2026, 12, 1, 9, 58, 29, 0, time.UTC); bp.ReleaseDate == nil || !bp.ReleaseDate.Equal(want) {
		t.Errorf("release date %v", bp.ReleaseDate)
	}
	main := findList(r.lists, "archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64")
	if main == nil || main.NotAutomatic {
		t.Errorf("main: %+v", main)
	}
	if ossl := findAvail(r.available, "openssl", "amd64"); ossl == nil || len(ossl.Versions) < 2 {
		t.Errorf("openssl: %+v", ossl)
	}
}

// Ubuntu's phased updates: noble-updates gives libssl3t64 3.0.13-0ubuntu3.17
// "Phased-Update-Percentage: 15"; 3.0.13-0ubuntu3.16 in noble-security is
// not phased (real lists of 2026-12-01).
func TestAptSourcesPhased(t *testing.T) {
	r, _ := collectApt(t, "ubuntu-24.04")
	ssl := findAvail(r.available, "libssl3t64", "amd64")
	if ssl == nil {
		t.Fatal("libssl3t64 not available")
	}
	got := map[string]int{}
	for _, v := range ssl.Versions {
		got[v.Version] = -1
		if v.Phased != nil {
			got[v.Version] = *v.Phased
		}
	}
	if got["3.0.13-0ubuntu3.17"] != 15 || got["3.0.13-0ubuntu3.16"] != -1 {
		t.Errorf("phased: %v", got)
	}
}

// The lowest percentage of a version in its lists counts; 100 and values
// that are not integers from 0 to 100 are not phased.
func TestReadPackagesListPhased(t *testing.T) {
	stanza := func(v, phased string) string {
		s := "Package: curl\nVersion: " + v + "\nArchitecture: amd64\n"
		if phased != "" {
			s += "Phased-Update-Percentage: " + phased + "\n"
		}
		return s + "\n"
	}
	fsys := fstest.MapFS{
		"a": {Data: []byte(stanza("1", "40") + stanza("2", "100") + stanza("3", "x") + stanza("4", "101") + stanza("5", "0"))},
		"b": {Data: []byte(stanza("1", "10") + stanza("2", ""))},
	}
	want := wantedPackages{"curl": {"amd64": true}}
	versions := map[string]map[string]*listed{}
	for _, n := range []string{"a", "b"} {
		if err := readPackagesList(fsys, n, "", n, 1<<20, want, versions); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]int{}
	for _, v := range availableFrom(versions)[0].Versions {
		got[v.Version] = -1
		if v.Phased != nil {
			got[v.Version] = *v.Phased
		}
	}
	if want := map[string]int{"1": 10, "2": -1, "3": -1, "4": -1, "5": 0}; !maps.Equal(got, want) {
		t.Errorf("phased %v, want %v", got, want)
	}
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadAptListsCompressionAndEdgeCases(t *testing.T) {
	pkgs := []model.Package{{Name: "curl", Arch: "amd64", Status: "installed"}, {Name: "tzdata", Arch: "all", Status: "installed"},
		{Name: "openssh-client", Arch: "amd64", Status: "installed"}}
	release := "Origin: Example\nSuite: stable\nCodename: x\nDate: Wed, 02 Dec 2026 05:48:37 +0000\n"
	// Written by apt itself with Acquire::GzipIndexes (testdata/lz4/README.md).
	aptLZ4, err := os.ReadFile("../../testdata/lz4/apt-bookworm-updates-Packages.lz4")
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{
		"var/lib/apt/lists/ex.org_dists_x_Release":                           {Data: []byte(release)},
		"var/lib/apt/lists/ex.org_dists_x_main_binary-amd64_Packages.gz":     {Data: gz(t, "Package: curl\nVersion: 8.0-1\nArchitecture: amd64\n\nPackage: tzdata\nVersion: 2026a-1\nArchitecture: all\n")},
		"var/lib/apt/lists/ex.org_dists_x_updates_binary-amd64_Packages.lz4": {Data: aptLZ4},
		"var/lib/apt/lists/ex.org_dists_x_extra_binary-amd64_Packages.zst":   {Data: []byte("zstd data")},
		"var/lib/apt/lists/ex.org_dists_x_broken_binary-amd64_Packages.gz":   {Data: []byte("not gzip")},
		"var/lib/apt/lists/ex.org_dists_x_bad_binary-amd64_Packages.lz4":     {Data: []byte("not lz4")},
		"var/lib/apt/lists/orphan.example_flat_Packages":                     {Data: []byte("Package: curl\nVersion: 7.0-1\nArchitecture: amd64\n")},
		"var/lib/apt/lists/partial/ignored_Packages":                         {Data: []byte("x")},
		"var/lib/apt/lists/lock":                                             {Data: []byte("")},
	}
	var warns []string
	lists, avail, err := ReadAptLists(context.Background(), fsys, pkgs, func(f string, _ ...any) { warns = append(warns, f) })
	if err != nil {
		t.Fatal(err)
	}
	if len(lists) != 6 {
		t.Fatalf("lists: %+v", lists)
	}
	if l := findList(lists, "ex.org_dists_x_extra_binary-amd64"); l == nil || l.Error != "unsupported compression zst" {
		t.Errorf("zst list must be reported unreadable: %+v", l)
	}
	if l := findList(lists, "ex.org_dists_x_broken_binary-amd64"); l == nil || l.Error == "" {
		t.Errorf("broken gzip must be reported: %+v", l)
	}
	if l := findList(lists, "ex.org_dists_x_bad_binary-amd64"); l == nil || !strings.Contains(l.Error, "not an LZ4 frame") {
		t.Errorf("broken lz4 must be reported: %+v", l)
	}
	if l := findList(lists, "ex.org_dists_x_updates_binary-amd64"); l == nil || l.Error != "" {
		t.Errorf("lz4 list written by apt: %+v", l)
	}
	if o := findAvail(avail, "openssh-client", "amd64"); o == nil || len(o.Versions) != 1 || o.Versions[0].Version != "1:9.2p1-2+deb12u7" {
		t.Errorf("openssh-client from the lz4 list: %+v", o)
	}
	if l := findList(lists, "ex.org_dists_x_main_binary-amd64"); l == nil || l.Origin != "Example" || l.ReleaseDate == nil || l.Error != "" {
		t.Errorf("gz list: %+v", l)
	}
	if c := findAvail(avail, "curl", "amd64"); c == nil || len(c.Versions) != 2 || c.Versions[0].Version != "8.0-1" {
		t.Errorf("curl: %+v", c)
	}
	if tz := findAvail(avail, "tzdata", "all"); tz == nil {
		t.Error("arch all package missing")
	}
	if len(warns) != 4 { // zst, broken gz, broken lz4, orphan without Release
		t.Errorf("warnings: %v", warns)
	}

	// Empty lists directory: ok, but availability is unknown -> warning.
	warns = nil
	lists, avail, err = ReadAptLists(context.Background(), fstest.MapFS{"var/lib/apt/lists/lock": {}}, pkgs, func(f string, _ ...any) { warns = append(warns, f) })
	if err != nil || len(lists) != 0 || len(avail) != 0 || len(warns) != 1 {
		t.Fatalf("empty: %v %v %v %v", lists, avail, err, warns)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := ReadAptLists(ctx, fsys, pkgs, nil); err == nil {
		t.Error("cancelled context must abort")
	}
}

func TestAptSourcesCollectorDeps(t *testing.T) {
	_, err := AptSourcesCollector{Root: fstest.MapFS{}}.Collect(context.Background(), &Run{})
	if !errors.Is(err, ErrUnsupported) {
		t.Errorf("no dpkg: %v", err)
	}
	_, err = AptSourcesCollector{Root: fstest.MapFS{"var/lib/dpkg/status": {}}}.Collect(context.Background(), &Run{})
	if err == nil || errors.Is(err, ErrUnsupported) {
		t.Errorf("dpkg failed: %v", err)
	}
	run := &Run{results: map[string]Result{"dpkg": &DpkgResult{}}}
	if _, err := (AptSourcesCollector{Root: fstest.MapFS{}}).Collect(context.Background(), run); err == nil {
		t.Error("missing lists dir must fail")
	}
}

func TestReleaseHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"main_binary-amd64":         "main|amd64",
		"updates_main_binary-arm64": "updates/main|arm64",
		"flat":                      "flat|",
	} {
		c, a := splitComponent(in)
		if c+"|"+a != want {
			t.Errorf("splitComponent(%q) = %s|%s", in, c, a)
		}
	}
	if parseReleaseDate("") != nil || parseReleaseDate("yesterday") != nil {
		t.Error("invalid dates must be nil")
	}
	signed := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: X\n- -dash escaped: y\n-----BEGIN PGP SIGNATURE-----\nabc\n"
	if got := string(stripClearsign([]byte(signed))); got != "Origin: X\n-dash escaped: y\n" {
		t.Errorf("stripClearsign = %q", got)
	}
	if _, err := readRelease(fstest.MapFS{"r": {Data: []byte("")}}, "r"); err == nil {
		t.Error("empty release must fail")
	}
	if !debVersionLess("1:1.0", "1:1.0+b1") || debVersionLess("2.0", "1.0") {
		t.Error("debVersionLess")
	}
	if !debVersionLess("a b", "c") { // unparsable: string order
		t.Error("fallback compare")
	}
}

// A list over the limit must fail, not be cut off: the packages after the
// cut would silently look unavailable.
func TestReadPackagesListOverLimitFails(t *testing.T) {
	list := "Package: curl\nVersion: 8.0-1\nArchitecture: amd64\n\nPackage: tzdata\nVersion: 2026a-1\nArchitecture: all\n"
	fsys := fstest.MapFS{"Packages": {Data: []byte(list)}}
	want := wantedPackages{"curl": {"amd64": true}, "tzdata": {"all": true}}
	for _, tt := range []struct {
		limit int64
		fail  bool
	}{{int64(len(list)), false}, {int64(len(list)) - 1, true}, {60, true}} {
		versions := map[string]map[string]*listed{}
		err := readPackagesList(fsys, "Packages", "", "x", tt.limit, want, versions)
		if tt.fail != (err != nil) || (tt.fail && !strings.Contains(err.Error(), "larger than")) {
			t.Errorf("limit %d: %v", tt.limit, err)
		}
		if !tt.fail && len(versions) != 2 {
			t.Errorf("limit %d: %v", tt.limit, versions)
		}
	}
}
