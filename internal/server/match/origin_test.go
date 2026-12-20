package match

import (
	"fmt"
	"testing"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// The versions are real: Debian's bookworm and the repositories' Packages
// files on 2026-12-15 (origin.go).
func TestOriginOf(t *testing.T) {
	debian := map[string]string{
		"nginx": "1.22.1-9+deb12u12", "php8.2": "8.2.36-1~deb12u1", "openssl": "3.0.22-1~deb12u2",
		"postgresql-15": "15.20-0+deb12u1", "curl": "7.88.1-10+deb12u14", "tzdata": "2025b-0+deb12u1",
		"linux": "6.1.158-1", "bash": "5.2.15-2", "libzip": "1.9.2-1",
	}
	apt := NewApt([]model.AptList{
		{ID: "deb.debian.org_debian_dists_bookworm_main_binary-amd64", Origin: "Debian"},
		{ID: "nginx.org_packages_debian_dists_bookworm_nginx_binary-amd64", Origin: "nginx"},
		{ID: "deb.nodesource.com_node_22.x_dists_nodistro_main_binary-amd64", Origin: ". nodistro"},
		{ID: "mirror.example_debian_dists_bookworm_main_binary-amd64", Origin: "Example Corp mirror"},
		{ID: "vendor.example_dists_bookworm_main_binary-amd64", Origin: "Example Vendor"},
		{ID: "deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64", Origin: "Debian Backports", NotAutomatic: true},
		{ID: "deb.debian.org_debian-security_dists_bookworm-security_main_binary-amd64", Origin: "Debian"},
	}, append(mirrored(24), []model.AvailablePackage{
		{Name: "nginx", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "1.31.9-1~bookworm", Lists: []string{"nginx.org_packages_debian_dists_bookworm_nginx_binary-amd64"}},
			{Version: "1.22.1-9+deb12u12", Lists: []string{"deb.debian.org_debian_dists_bookworm_main_binary-amd64"}}}},
		{Name: "nodejs", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "22.9.0-1nodesource1", Lists: []string{"deb.nodesource.com_node_22.x_dists_nodistro_main_binary-amd64"}}}},
		{Name: "bash", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "5.2.15-2+b8", Lists: []string{"mirror.example_debian_dists_bookworm_main_binary-amd64"}}}},
		{Name: "curl", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "8.14.1-2+deb13u2~bpo13+1", Lists: []string{"deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64"}}}},
		{Name: "libssl3", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "3.0.23-1", Lists: []string{"deb.debian.org_debian-security_dists_bookworm-security_main_binary-amd64"}}}},
		{Name: "libzip4", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "1.9.2-1", Lists: []string{"vendor.example_dists_bookworm_main_binary-amd64"}}}},
	}...))
	for _, tc := range []struct {
		name, src, version, srcVersion string
		apt                            bool
		want                           Origin // zero: Debian's
		kind                           int
	}{
		// Markers of other repositories, named by the list that holds the
		// version, else by the marker.
		{"nginx", "nginx", "1.31.9-1~bookworm", "", true, Origin{store.OriginOther, "nginx", "version marker ~bookworm"}, 0},
		{"nginx", "nginx", "1.31.9-1~bookworm", "", false, Origin{store.OriginOther, OtherRepository, "version marker ~bookworm"}, 0},
		{"postgresql-17", "postgresql-17", "17.12-1.pgdg12+1", "", false, Origin{store.OriginOther, "apt.postgresql.org", "version marker pgdg"}, 0},
		{"libpq5", "postgresql-18", "19.0-2.pgdg12+1", "", false, Origin{store.OriginOther, "apt.postgresql.org", "version marker pgdg"}, 0},
		{"php8.2-cli", "php8.2", "8.2.36-5+debsuryorg12.1+1", "", false, Origin{store.OriginOther, "deb.sury.org", "version marker debsuryorg"}, 0},
		{"php8.2-cli", "php8.2", "8.2.20-1+0~20240607.43+debian12~1.gbp1f4d4d", "", false,
			Origin{store.OriginOther, "deb.sury.org", "version marker +0~20240607.43+debian12~1.gbp"}, 0},
		{"nodejs", "nodejs", "22.9.0-1nodesource1", "", true, Origin{store.OriginOther, "nodistro", "version marker nodesource"}, 0},
		{"docker-ce", "docker-ce", "5:29.9.3-1~debian.12~bookworm", "", false, Origin{store.OriginOther, "download.docker.com", "version marker ~debian.12~"}, 0},
		// Debian's backports: an origin of their own, before the update
		// markers they carry (live versions, bookworm-backports).
		{"curl", "curl", "8.14.1-2+deb13u2~bpo13+1", "", true, Origin{store.OriginBackports, Backports, "version marker ~bpo13"}, 0},
		{"systemd", "systemd", "254.26-1~bpo12+1", "", false, Origin{store.OriginBackports, Backports, "version marker ~bpo12"}, 0},
		// Newer than the tracker's, but a Debian list of the host offers
		// exactly that version (the tracker lags behind bookworm-security).
		{"libssl3", "openssl", "3.0.23-1", "", true, Origin{}, 0},
		{"libssl3", "openssl", "3.0.24-1", "", true, Origin{store.OriginOther, OtherRepository, "newer than Debian's 3.0.22-1~deb12u2"}, 0},
		// Newer than Debian's newest version in the release.
		{"nginx", "nginx", "1.27.3-1", "", false, Origin{store.OriginOther, OtherRepository, "newer than Debian's 1.22.1-9+deb12u12"}, 0},
		{"php8.2-fpm", "php8.2", "8.2.37-1", "", false, Origin{store.OriginOther, OtherRepository, "newer than Debian's 8.2.36-1~deb12u1"}, 0},
		// Debian's: stable and security updates, older versions (no longer
		// in the lists), binNMUs, a mirror with its own Origin.
		{"nginx", "nginx", "1.22.1-9+deb12u9", "", true, Origin{}, 0},
		{"libssl3", "openssl", "3.0.20-1~deb12u2", "", false, Origin{}, 0},
		{"tzdata", "tzdata", "2026a-0+deb12u1", "", false, Origin{}, 0}, // stable-updates, newer than the tracker's
		{"postgresql-15", "postgresql-15", "15.18-0+deb12u1", "", false, Origin{}, 0},
		{"bash", "bash", "5.2.15-2+b8", "5.2.15-2", true, Origin{}, 0},
		{"libc6", "glibc", "2.36-9", "", false, Origin{}, 0}, // the tracker names no version: not compared
		// Offered only by another repository's lists, nothing in the
		// version tells: cannot be told (its findings are unconfirmed).
		{"libzip4", "libzip", "1.9.2-1", "", true, Origin{store.OriginOther, "Example Vendor", "offered only by its package lists"}, originUncertain},
		// Kernel packages are matched on their own.
		{"linux-image-6.1.0-41-amd64", "linux-signed-amd64", "6.1.158+1", "", false, Origin{}, 0},
		{"linux-image-6.12.9+bpo-amd64", "linux-signed-amd64", "6.12.9-1~bpo12+1", "", false, Origin{}, 0},
	} {
		sv := tc.srcVersion
		if sv == "" {
			sv = tc.version
		}
		c := store.Component{Kind: "deb", Name: tc.name, Arch: "amd64", Version: tc.version, SourceName: tc.src, SourceVersion: sv}
		var a *Apt
		if tc.apt {
			a = apt
		}
		kind := tc.kind
		if kind == originDebian && tc.want != (Origin{}) {
			kind = originOther
		}
		got, gotKind := newOrigins(DistroDebian, a, func(src string) string { return debian[src] }, 40).of(c)
		if got != tc.want || gotKind != kind {
			t.Errorf("%s %s (lists %v): %+v %d, want %+v %d", tc.name, tc.version, tc.apt, got, gotKind, tc.want, kind)
		}
	}
}

// mirrored are n packages a company mirror of Debian holds, with its own
// Origin: a quarter of the installed packages makes it the distribution's.
func mirrored(n int) []model.AvailablePackage {
	out := make([]model.AvailablePackage, 0, n)
	for i := range n {
		out = append(out, model.AvailablePackage{Name: fmt.Sprintf("lib%d", i), Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "1.0-1", Lists: []string{"mirror.example_debian_dists_bookworm_main_binary-amd64"}}}})
	}
	return out
}

func TestCleanOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"Debian": "Debian", ". nodistro": "nodistro", " nginx ": "nginx", "bad\x00\x1bname": "badname",
		"": "", string(make([]byte, 100)): "",
	} {
		if got := cleanOrigin(in); got != want {
			t.Errorf("cleanOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

// A package not from Debian gets no finding, and the finding it had before
// (nginx replaced by nginx.org's) closes with the repository as the reason;
// its origin is stored. Debian's packages of the same host are matched as
// before.
func TestNotFromDebian(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm,
		store.DebianAdvisory{Release: "bookworm", Source: "nginx", Advisory: "CVE-2099-1001", Status: "resolved",
			FixedVersion: "1.22.1-9+deb12u12", Urgency: "high", RepoVersion: "1.22.1-9+deb12u12"},
		store.DebianAdvisory{Release: "bookworm", Source: "postgresql-15", Advisory: "CVE-2099-1002", Status: "open",
			RepoVersion: "15.20-0+deb12u1"},
		store.DebianAdvisory{Release: "bookworm", Source: "curl", Advisory: "CVE-2099-1003", Status: "resolved",
			FixedVersion: "7.88.1-10+deb12u14", RepoVersion: "7.88.1-10+deb12u14"})
	curl := pkg("curl", "curl", "7.88.1-10+deb12u12")
	e.scan([]model.Package{pkg("nginx", "nginx", "1.22.1-9+deb12u9"), curl})
	e.match()
	if f := e.findings()["CVE-2099-1001"]; !store.FindingOpen(f.State) {
		t.Fatalf("Debian's nginx: %+v", f)
	}

	e.scan([]model.Package{pkg("nginx", "nginx", "1.31.9-1~bookworm"), pkg("postgresql-15", "postgresql-15", "15.21-1.pgdg12+1"), curl})
	e.match()
	fs := e.findings()
	if f := fs["CVE-2099-1001"]; f.State != store.FindingPackageRemoved ||
		len(f.Reasons) != 1 || f.Reasons[0] != "from another repository (version marker ~bookworm): not from Debian, not assessed with Debian's data" {
		t.Errorf("nginx from nginx.org: %s %q", f.State, f.Reasons)
	}
	if _, ok := fs["CVE-2099-1002"]; ok {
		t.Errorf("PGDG's postgresql-15 has a finding: %+v", fs["CVE-2099-1002"])
	}
	if f := fs["CVE-2099-1003"]; !store.FindingOpen(f.State) {
		t.Errorf("Debian's curl: %+v", f)
	}
	got, err := e.st.PackageOriginsByHost(t.Context(), hostID)
	if err != nil {
		t.Fatal(err)
	}
	want := []store.PackageOrigin{
		{Name: "nginx", Arch: "amd64", Kind: store.OriginOther, Origin: OtherRepository, Basis: "version marker ~bookworm"},
		{Name: "postgresql-15", Arch: "amd64", Kind: store.OriginOther, Origin: "apt.postgresql.org", Basis: "version marker pgdg"},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("origins %+v, want %+v", got, want)
	}

	// Back to Debian's nginx: the finding reopens, the origin is gone.
	e.scan([]model.Package{pkg("nginx", "nginx", "1.22.1-9+deb12u9"), curl})
	e.match()
	if f := e.findings()["CVE-2099-1001"]; !store.FindingOpen(f.State) {
		t.Errorf("Debian's nginx again: %+v", f)
	}
	if got, _ := e.st.PackageOriginsByHost(t.Context(), hostID); len(got) != 0 {
		t.Errorf("origins %+v", got)
	}
}

// A package whose origin cannot be told (offered only by another
// repository's lists, nothing in its version tells) is never "fixed": its
// finding stays open, unconfirmed, and creates no action.
func TestUncertainOriginIsUnconfirmed(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm, store.DebianAdvisory{Release: "bookworm", Source: "libzip", Advisory: "CVE-2099-1101",
		Status: "resolved", FixedVersion: "1.9.2-1", RepoVersion: "1.9.2-1"})
	e.lists = []model.AptList{{ID: "vendor", Origin: "Example Vendor", Codename: "bookworm", ModifiedAt: e.now}}
	e.scan([]model.Package{pkg("libzip4", "libzip", "1.9.2-1")},
		model.AvailablePackage{Name: "libzip4", Arch: "amd64", Versions: []model.AvailableVersion{{Version: "1.9.2-1", Lists: []string{"vendor"}}}})
	e.match()
	f, ok := e.findings()["CVE-2099-1101"]
	want := "origin unknown: libzip4 1.9.2-1 is offered only by the package lists of Example Vendor, without a marker or a version newer than Debian's"
	if !ok || !store.FindingOpen(f.State) || f.Unconfirmed != want {
		t.Fatalf("finding: %+v", f)
	}
	if UnconfirmedCause(f.Unconfirmed) != UnconfirmedOrigin {
		t.Errorf("cause %q", UnconfirmedCause(f.Unconfirmed))
	}
	// Offered by Debian's lists as well: Debian's, fixed.
	e.scan([]model.Package{pkg("libzip4", "libzip", "1.9.2-1")},
		model.AvailablePackage{Name: "libzip4", Arch: "amd64", Versions: []model.AvailableVersion{{Version: "1.9.2-1", Lists: []string{"vendor", "main"}}}})
	e.match()
	if f := e.findings()["CVE-2099-1101"]; f.State != store.FindingRemediated {
		t.Errorf("offered by Debian too: %s %q", f.State, f.Unconfirmed)
	}
}

// Debian's backports are an origin of their own, not assessed; a version
// newer than the tracker's newest stays Debian's when a Debian list of the
// host offers exactly it (the tracker lags behind bookworm-security).
func TestBackportsAndTrackerLag(t *testing.T) {
	e := newEnv(t)
	e.mustTracker(bookworm,
		store.DebianAdvisory{Release: "bookworm", Source: "systemd", Advisory: "CVE-2099-1201", Status: "open", RepoVersion: "252.39-1~deb12u1"},
		store.DebianAdvisory{Release: "bookworm", Source: "openssl", Advisory: "CVE-2099-1202", Status: "open", RepoVersion: "3.0.22-1~deb12u2"})
	e.lists = []model.AptList{{ID: "backports", Origin: "Debian Backports", Codename: "bookworm-backports", NotAutomatic: true,
		ButAutomaticUpgrades: true, ModifiedAt: e.now}}
	ssl := pkg("libssl3", "openssl", "3.0.23-1")
	e.scan([]model.Package{pkg("systemd", "systemd", "254.26-1~bpo12+1"), ssl},
		model.AvailablePackage{Name: "systemd", Arch: "amd64", Versions: []model.AvailableVersion{{Version: "254.26-1~bpo12+1", Lists: []string{"backports"}}}},
		model.AvailablePackage{Name: "libssl3", Arch: "amd64", Versions: []model.AvailableVersion{{Version: "3.0.23-1", Lists: []string{"security"}}}})
	e.match()
	fs := e.findings()
	if _, ok := fs["CVE-2099-1201"]; ok {
		t.Errorf("backports systemd has a finding: %+v", fs["CVE-2099-1201"])
	}
	if f := fs["CVE-2099-1202"]; !store.FindingOpen(f.State) || f.Unconfirmed != "" {
		t.Errorf("libssl3 from bookworm-security, newer than the tracker knows: %+v", f)
	}
	got, err := e.st.PackageOriginsByHost(t.Context(), hostID)
	if err != nil {
		t.Fatal(err)
	}
	want := store.PackageOrigin{Name: "systemd", Arch: "amd64", Kind: store.OriginBackports, Origin: Backports, Basis: "version marker ~bpo12"}
	if len(got) != 1 || got[0] != want {
		t.Errorf("origins %+v", got)
	}

	// Not offered by a Debian list: newer than Debian's, from another repository.
	e.scan([]model.Package{ssl})
	e.match()
	if f := e.findings()["CVE-2099-1202"]; f.State != store.FindingPackageRemoved ||
		f.Reasons[0] != "from another repository (newer than Debian's 3.0.22-1~deb12u2): not from Debian, not assessed with Debian's data" {
		t.Errorf("libssl3 without a list: %s %q", f.State, f.Reasons)
	}
}
