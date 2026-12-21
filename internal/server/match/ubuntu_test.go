package match

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestUbuntuRows(t *testing.T) {
	rows := []store.UbuntuAdvisory{
		// Fixed in the standard archive; Ubuntu Pro has a row too.
		{Release: "24.04", Source: "openssl", Advisory: "CVE-2099-0001", FixedVersion: "3.0.13-0ubuntu3.6", Priority: "high"},
		{Release: "24.04", Source: "openssl", Advisory: "CVE-2099-0001", Pro: true, FixedVersion: "3.0.13-0ubuntu3.6+esm1", Priority: "high"},
		// Unfixed in the standard archive, fixed in Ubuntu Pro.
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0002", Priority: "medium"},
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0002", Pro: true, FixedVersion: "8.5.0-2ubuntu10.6+esm1", Priority: "medium"},
		// Only in Ubuntu Pro (universe packages: esm-apps).
		{Release: "24.04", Source: "tesseract", Advisory: "CVE-2099-0003", Pro: true, FixedVersion: "5.3.4-1ubuntu0.1~esm1", Priority: "low"},
		// Unfixed everywhere.
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0004", Priority: "negligible"},
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0004", Pro: true},
	}
	got := UbuntuRows(rows)
	want := []store.DebianAdvisory{
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0002", Status: "resolved", FixedVersion: "8.5.0-2ubuntu10.6+esm1", Urgency: "medium", ProOnly: true},
		{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0004", Status: "open", Urgency: "negligible"},
		{Release: "24.04", Source: "openssl", Advisory: "CVE-2099-0001", Status: "resolved", FixedVersion: "3.0.13-0ubuntu3.6", Urgency: "high"},
		{Release: "24.04", Source: "tesseract", Advisory: "CVE-2099-0003", Status: "resolved", FixedVersion: "5.3.4-1ubuntu0.1~esm1", Urgency: "low", ProOnly: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows:\n got %+v\nwant %+v", got, want)
	}
}

// The versions are real: noble's archive and the repositories' Packages
// files on 2026-12-19 (origin.go).
func TestOriginOfUbuntu(t *testing.T) {
	apt := NewApt([]model.AptList{
		{ID: "archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64", Origin: "Ubuntu", Codename: "noble"},
		{ID: "esm.ubuntu.com_apps_ubuntu_dists_noble-apps-security_main_binary-amd64", Origin: "UbuntuESMApps", Suite: "noble-apps-security"},
		{ID: "ppa.launchpadcontent.net_ondrej_php_ubuntu_dists_noble_main_binary-amd64", Origin: "LP-PPA-ondrej-php"},
		{ID: "esm.ubuntu.com_fips-updates_ubuntu_dists_noble-updates_main_binary-amd64", Origin: "UbuntuFIPSUpdates"},
		{ID: "deb.debian.org_debian_dists_bookworm_main_binary-amd64", Origin: "Debian"},
	}, []model.AvailablePackage{
		{Name: "php8.3-cli", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "8.3.37-2+ubuntu24.04.1+deb.sury.org+1", Lists: []string{"ppa.launchpadcontent.net_ondrej_php_ubuntu_dists_noble_main_binary-amd64"}}}},
		{Name: "tesseract-ocr", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "5.3.4-1ubuntu0.1~esm1", Lists: []string{"esm.ubuntu.com_apps_ubuntu_dists_noble-apps-security_main_binary-amd64"}}}},
		{Name: "libssl3t64", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "3.0.13-0ubuntu3.6+Fips1", Lists: []string{"esm.ubuntu.com_fips-updates_ubuntu_dists_noble-updates_main_binary-amd64"}}}},
		{Name: "libzip4", Arch: "amd64", Versions: []model.AvailableVersion{
			{Version: "1.9.2-1+deb12u1", Lists: []string{"deb.debian.org_debian_dists_bookworm_main_binary-amd64"}}}},
	})
	for _, tc := range []struct {
		name, src, version string
		apt                bool
		want               Origin // zero: Ubuntu's
		kind               int
	}{
		{"docker-ce", "docker-ce", "5:29.9.3-1~ubuntu.24.04~noble", false, Origin{store.OriginOther, "download.docker.com", "version marker ~ubuntu.24.04~"}, 0},
		{"nginx", "nginx", "1.30.9-1~noble", false, Origin{store.OriginOther, OtherRepository, "version marker ~noble"}, 0},
		{"postgresql-17", "postgresql-17", "17.12-1.pgdg24.04+1", false, Origin{store.OriginOther, "apt.postgresql.org", "version marker pgdg"}, 0},
		{"php8.3-cli", "php8.3", "8.3.37-2+ubuntu24.04.1+deb.sury.org+1", true,
			Origin{store.OriginOther, "LP-PPA-ondrej-php", "version marker +deb.sury.org"}, 0},
		{"nodejs", "nodejs", "22.24.0-ns6.3.11", false, Origin{store.OriginOther, "deb.nodesource.com", "version marker ns6.3"}, 0},
		{"hello", "hello", "2.10-3ubuntu1~ppa1", false, Origin{store.OriginOther, OtherRepository, "version marker ~ppa1"}, 0},
		// Ubuntu's backports: by the marker in the revision only.
		{"golang-1.23-go", "golang-1.23", "1.23.1-1~bpo24.04.1", false, Origin{store.OriginBackports, UbuntuBackports, "version marker ~bpo24.04"}, 0},
		{"cargo-1.83", "rustc-1.83", "1.83.0+dfsg0ubuntu1~bpo2-0ubuntu0.24.04.1", false, Origin{}, 0},
		// Ubuntu's own: security updates, Debian's update markers in
		// Ubuntu's rebuilds, Ubuntu Pro's ESM archives.
		{"libssl3t64", "openssl", "3.0.13-0ubuntu3.6", false, Origin{}, 0},
		{"libdbd-mysql-perl", "libdbd-mysql-perl", "4.050-5+deb13u1build0.24.04.1", false, Origin{}, 0},
		{"tesseract-ocr", "tesseract", "5.3.4-1ubuntu0.1~esm1", true, Origin{}, 0},
		// Offered only by lists that are not the release's own (FIPS, a
		// Debian repository): cannot be told, findings unconfirmed.
		{"libssl3t64", "openssl", "3.0.13-0ubuntu3.6+Fips1", true, Origin{store.OriginOther, "UbuntuFIPSUpdates", "offered only by its package lists"}, originUncertain},
		{"libzip4", "libzip", "1.9.2-1+deb12u1", true, Origin{store.OriginOther, "Debian", "offered only by its package lists"}, originUncertain},
	} {
		c := store.Component{Kind: "deb", Name: tc.name, Arch: "amd64", Version: tc.version, SourceName: tc.src, SourceVersion: tc.version}
		var a *Apt
		if tc.apt {
			a = apt
		}
		kind := tc.kind
		if kind == originDebian && tc.want != (Origin{}) {
			kind = originOther
		}
		got, gotKind := newOrigins(DistroUbuntu, a, func(string) string { return "" }, 40).of(c)
		if got != tc.want || gotKind != kind {
			t.Errorf("%s %s (lists %v): %+v %d, want %+v %d", tc.name, tc.version, tc.apt, got, gotKind, tc.want, kind)
		}
	}
}

// ubuntuEnv is env with an Ubuntu 24.04 host and Canonical's data.
func ubuntuEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.release = "noble"
	e.os = &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble", PrettyName: "Ubuntu 24.04.3 LTS"}
	return e
}

// ubuntuFeed imports a generation of ubuntu-osv with the given releases.
func (e *env) ubuntuFeed(releases []string, rows ...store.UbuntuAdvisory) {
	e.t.Helper()
	e.ubuntuFeedKernel(releases, rows, nil)
}

// ubuntuFeedKernel imports a generation of ubuntu-osv with kernel rows.
func (e *env) ubuntuFeedKernel(releases []string, rows []store.UbuntuAdvisory, kernel []store.UbuntuKernelAdvisory) {
	e.t.Helper()
	ctx := e.t.Context()
	gen, err := e.st.BeginFeedImport(ctx, feeds.UbuntuFeed)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.InsertUbuntuAdvisories(ctx, gen, rows); err != nil {
		e.t.Fatal(err)
	}
	if len(kernel) > 0 {
		if err := e.st.InsertUbuntuKernelAdvisories(ctx, gen, kernel); err != nil {
			e.t.Fatal(err)
		}
	}
	st := store.FeedState{Name: feeds.UbuntuFeed, Gen: gen, LastAttempt: e.now, LastSuccess: e.now, LastChange: e.now,
		Records: int64(len(rows)), Releases: releases}
	if err := e.st.CommitFeedImport(ctx, st, nil); err != nil {
		e.t.Fatal(err)
	}
}

var ubuntuRows = []store.UbuntuAdvisory{
	{Release: "24.04", Source: "openssl", Advisory: "CVE-2099-0001", FixedVersion: "3.0.13-0ubuntu3.6", Priority: "high"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0002", Priority: "medium"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0002", Pro: true, FixedVersion: "8.5.0-2ubuntu10.6+esm1", Priority: "medium"},
	{Release: "24.04", Source: "curl", Advisory: "CVE-2099-0004", Priority: "negligible"},
	{Release: "24.04", Source: "openssl", Advisory: "CVE-2099-0005", FixedVersion: "3.0.13-0ubuntu3.1", Priority: "medium"}, // fixed before
	{Release: "22.04", Source: "openssl", Advisory: "CVE-2099-0006", FixedVersion: "3.0.2-0ubuntu1.20", Priority: "high"},   // another release
}

var ubuntuInstalled = []model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.5"), pkg("curl", "curl", "8.5.0-2ubuntu10.5")}

func TestUbuntuHost(t *testing.T) {
	e := ubuntuEnv(t)
	e.ubuntuFeed([]string{"22.04", "24.04"}, ubuntuRows...)
	e.kernel = &model.Kernel{Running: "6.8.0-90-generic", Build: "#91-Ubuntu SMP PREEMPT_DYNAMIC", RunningPackage: "linux-image-6.8.0-90-generic",
		Installed: []model.KernelImage{{Package: "linux-image-6.8.0-90-generic", Version: "6.8.0-90.91", Release: "6.8.0-90-generic"}}}
	newer := available("libssl3t64", "amd64", model.AvailableVersion{Version: "3.0.13-0ubuntu3.6", Lists: []string{"security"}})
	e.scan(ubuntuInstalled, newer)
	e.match()
	st := e.state()
	if st.Status != store.MatchMatched || st.Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("state: %+v", st)
	}
	fs := e.findings()
	if len(fs) != 3 {
		t.Fatalf("findings: %+v", fs)
	}
	if f := e.wantState("CVE-2099-0001", store.FindingFixAvailable); f.Ecosystem != "Ubuntu:24.04" || f.Urgency != "high" ||
		f.FixedVersion != "3.0.13-0ubuntu3.6" || f.TrackerStatus != "" {
		t.Errorf("standard fix: %+v", f)
	}
	// Fixed only in Ubuntu Pro, which the host does not have.
	f := e.wantState("CVE-2099-0002", store.FindingFixPublished)
	if len(f.Reasons) == 0 || !ProOnly(f.Reasons[0]) || !strings.Contains(f.Reasons[0], "Ubuntu Pro is not enabled") ||
		FixCause(f.Reasons[0]) != CauseProOnly || f.FixedVersion != "8.5.0-2ubuntu10.6+esm1" {
		t.Errorf("Pro only: %+v", f)
	}
	if f := e.wantState("CVE-2099-0004", store.FindingAffected); f.Urgency != "negligible" {
		t.Errorf("unfixed: %+v", f)
	}
	if !slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool { return is.Variant == store.AptEnableESM }) {
		t.Errorf("no enable-esm: %+v", st.Pending.AptSources)
	}
	for _, is := range st.Pending.AptSources {
		if is.Variant == store.AptEnableESM && slices.Contains(f.Reasons, is.Reason) {
			t.Errorf("enable-esm is a host-wide reason: %+v", f.Reasons)
		}
	}
	// The running kernel's package is not in the package list: a gap,
	// never up to date (the kernel itself: ubuntukernel_test.go).
	if !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool {
		return g.Short == "Kernel not from Ubuntu: kernel not checked"
	}) {
		t.Errorf("kernel gap: %+v", st.Gaps)
	}

	// Ubuntu Pro enabled (esm-apps list): never told to enable it, and its
	// fix is installable once apt offers it.
	e.lists = []model.AptList{{ID: "esm-apps", Origin: "UbuntuESMApps", Suite: "noble-apps-security", Codename: "noble", ModifiedAt: e.now}}
	e.scan(ubuntuInstalled, newer)
	e.match()
	st = e.state()
	if slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool { return is.Variant == store.AptEnableESM }) {
		t.Errorf("enable-esm with Ubuntu Pro: %+v", st.Pending.AptSources)
	}
	if f := e.wantState("CVE-2099-0002", store.FindingFixPublished); !strings.Contains(f.Reasons[0], "esm-apps enabled, but apt does not offer the fix") {
		t.Errorf("Pro enabled, fix not offered: %+v", f.Reasons)
	}
	esm := available("curl", "amd64", model.AvailableVersion{Version: "8.5.0-2ubuntu10.6+esm1", Lists: []string{"esm-apps"}})
	e.scan(ubuntuInstalled, newer, esm)
	e.match()
	e.wantState("CVE-2099-0002", store.FindingFixAvailable)

	// Installed: the fixes close the findings.
	e.scan([]model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.6"), pkg("curl", "curl", "8.5.0-2ubuntu10.6+esm1")})
	e.match()
	e.wantState("CVE-2099-0001", store.FindingRemediated)
	e.wantState("CVE-2099-0002", store.FindingRemediated)
	e.wantState("CVE-2099-0004", store.FindingAffected)
}

// A host whose fixes are all in the standard archive is not told to enable
// Ubuntu Pro.
func TestUbuntuNoEnableESMWithoutProFix(t *testing.T) {
	e := ubuntuEnv(t)
	e.ubuntuFeed([]string{"24.04"}, ubuntuRows[0])
	e.scan(ubuntuInstalled)
	e.match()
	st := e.state()
	if slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool { return is.Variant == store.AptEnableESM }) {
		t.Errorf("enable-esm: %+v", st.Pending.AptSources)
	}
}

// FIPS, Realtime and BlueField kernels are in ecosystems the feed does not
// import: no data, never up to date (decided 2026-12-19).
func TestUbuntuUnimportedKernel(t *testing.T) {
	for _, tc := range []struct{ running, name string }{
		{"5.15.0-1060-fips", "FIPS"}, {"5.15.0-1045-azure-fips", "FIPS"},
		{"6.8.1-1015-realtime", "Realtime"}, {"5.15.0-1040-bluefield", "NVIDIA BlueField"},
	} {
		e := ubuntuEnv(t)
		e.ubuntuFeed([]string{"24.04"}, ubuntuRows...)
		e.kernel = &model.Kernel{Running: tc.running, RunningPackage: "linux-image-" + tc.running,
			Installed: []model.KernelImage{{Package: "linux-image-" + tc.running, Version: "1", Release: tc.running}}}
		e.scan(ubuntuInstalled)
		e.match()
		st := e.state()
		if !slices.ContainsFunc(st.Gaps, func(g store.Gap) bool {
			return g.Short == "No vulnerability data for the "+tc.name+" kernel" && strings.Contains(g.Detail, "unknown, not up to date")
		}) {
			t.Errorf("%s: gaps %+v", tc.running, st.Gaps)
		}
	}
}

// A release the configuration does not import has no data; a host of a
// release Provenum does not match is named.
func TestUbuntuReleaseNotImported(t *testing.T) {
	e := ubuntuEnv(t)
	e.ubuntuFeed([]string{"22.04"}, ubuntuRows...)
	e.scan(ubuntuInstalled)
	e.match()
	st := e.state()
	if st.Status != store.MatchNoAdvisoryData || !strings.Contains(st.Gaps[0].Detail, "release not imported from Canonical's OSV data") {
		t.Errorf("state: %+v", st)
	}

	e.os = &model.OSRelease{ID: "fedora", VersionID: "43", PrettyName: "Fedora Linux 43"}
	e.scan(ubuntuInstalled)
	e.match()
	if st := e.state(); st.Status != store.MatchNoAdvisoryData || !strings.Contains(st.Gaps[0].Detail, "matches Debian and Ubuntu hosts so far") {
		t.Errorf("fedora: %+v", st)
	}
}

// An Ubuntu host whose security mirror stands still while noble-updates is
// fresh (found 2026-12-21): the pending updates are unknown with the age of
// the security lists, never "up to date".
func TestUbuntuSecurityListsOutdated(t *testing.T) {
	e := ubuntuEnv(t)
	e.ubuntuFeed([]string{"24.04"})
	e.listAge = 10 * 24 * time.Hour // main and security
	e.lists = []model.AptList{{ID: "updates", Codename: "noble-updates", ModifiedAt: e.now}}
	e.scan([]model.Package{pkg("curl", "curl", "8.5.0-2ubuntu10.6")})
	e.match()
	st := e.state()
	if st.Pending.Updates == nil || st.Pending.Updates.Packages != 0 ||
		st.Pending.Updates.ListsOutdated != "security lists 10 days old" {
		t.Fatalf("state: %s %+v", st.Status, st.Pending.Updates)
	}
	if !slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool {
		return is.Variant == store.AptRefresh && is.Reason == "noble-security lists 10 days old"
	}) {
		t.Errorf("apt sources: %+v", st.Pending.AptSources)
	}
}

// An Ubuntu host with Canonical's data: lists older than apt_lists_max_age
// are "apt lists N days old" (apt is the package manager), in the pending
// updates and as the cause of refreshing them, never "up to date".
func TestUbuntuListsOutdated(t *testing.T) {
	e := ubuntuEnv(t)
	e.ubuntuFeed([]string{"24.04"})
	e.listAge = 199 * 24 * time.Hour
	e.scan([]model.Package{pkg("curl", "curl", "8.5.0-2ubuntu10.6")})
	e.match()
	st := e.state()
	if st.Status != store.MatchMatched || st.Pending.Updates == nil || st.Pending.Updates.Packages != 0 ||
		st.Pending.Updates.ListsOutdated != "apt lists 199 days old" {
		t.Fatalf("state: %s %+v", st.Status, st.Pending.Updates)
	}
	if !slices.ContainsFunc(st.Pending.AptSources, func(is store.AptIssue) bool {
		return is.Variant == store.AptRefresh && is.Short == "apt lists 199 days old"
	}) {
		t.Errorf("apt sources: %+v", st.Pending.AptSources)
	}
}
