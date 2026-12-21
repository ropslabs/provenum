package where

import (
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Advisories only Canonical's data lists.
const (
	ubuntuPHP         = "CVE-2099-0301" // php8.3, fixed only in Ubuntu Pro
	ubuntuJammy       = "CVE-2099-0302" // openssl in 22.04 only
	ubuntuKernel      = "CVE-2099-0401" // the kernel only: linux fixed after the running build
	ubuntuKernelFixed = "CVE-2099-0402" // linux fixed before the running build
	ubuntuKernelOther = "CVE-2099-0403" // another kernel variant only
	ubuntuKernelJammy = "CVE-2099-0404" // the kernel in 22.04 only
)

// ubuntuFleet is fleet with Canonical's data for ubuntu-01 (24.04), which
// runs the GA kernel 6.8.0-90.91 (variant linux, image from linux-signed).
func ubuntuFleet(t *testing.T) store.Store {
	t.Helper()
	return ubuntuFleetWith(t, nil)
}

// ubuntuFleetWith is ubuntuFleet with ubuntu-01's snapshot changed by edit.
func ubuntuFleetWith(t *testing.T, edit func(*model.Snapshot)) store.Store {
	t.Helper()
	st := fleetWith(t, func(s *model.Snapshot) {
		if edit != nil {
			defer edit(s)
		}
		v := "6.8.0-90.91"
		for _, p := range [][2]string{{"linux-image-6.8.0-90-generic", "linux-signed"}, {"linux-modules-6.8.0-90-generic", "linux"}} {
			s.Packages = append(s.Packages, model.Package{Name: p[0], Arch: "amd64", Version: v, SourceName: p[1], SourceVersion: v, Status: "installed"})
		}
		s.Collectors = append(s.Collectors, model.CollectorRun{Name: "kernel", Status: model.StatusOK})
		s.Host.Kernel = &model.Kernel{Running: "6.8.0-90-generic", Build: "#91-Ubuntu SMP PREEMPT_DYNAMIC Thu Nov 20 10:00:00 UTC 2026",
			RunningPackage: "linux-image-6.8.0-90-generic",
			Installed:      []model.KernelImage{{Package: "linux-image-6.8.0-90-generic", Version: v, Release: "6.8.0-90-generic"}}}
	})
	ctx := t.Context()
	now := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	gen, err := st.BeginFeedImport(ctx, feeds.UbuntuFeed)
	if err != nil {
		t.Fatal(err)
	}
	rows := []store.UbuntuAdvisory{
		{Release: "24.04", Source: "openssl", Advisory: actiontest.OpenSSLCVE, FixedVersion: "3.0.13-0ubuntu3.5", Priority: "medium"},
		{Release: "24.04", Source: "openssl", Advisory: actiontest.OpenSSLBackport, FixedVersion: "3.0.13-0ubuntu3.2", Priority: "low"},
		{Release: "24.04", Source: "php8.3", Advisory: ubuntuPHP, Priority: "high"},
		{Release: "24.04", Source: "php8.3", Advisory: ubuntuPHP, Pro: true, FixedVersion: "8.3.6-0ubuntu0.24.04.3+esm1", Priority: "high"},
		{Release: "22.04", Source: "openssl", Advisory: ubuntuJammy, FixedVersion: "3.0.2-0ubuntu1.20", Priority: "medium"},
	}
	if err := st.InsertUbuntuAdvisories(ctx, gen, rows); err != nil {
		t.Fatal(err)
	}
	kernel := []store.UbuntuKernelAdvisory{
		{Release: "24.04", Advisory: ubuntuKernel, Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {FixedVersion: "6.8.0-91.92"}}},
		{Release: "24.04", Advisory: ubuntuKernelFixed, Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {FixedVersion: "6.8.0-88.89"}}},
		{Release: "24.04", Advisory: ubuntuKernelOther, Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux-aws": {}}},
		{Release: "22.04", Advisory: ubuntuKernelJammy, Priority: "high", Variants: map[string]store.UbuntuKernelFix{"linux": {}}},
	}
	if err := st.InsertUbuntuKernelAdvisories(ctx, gen, kernel); err != nil {
		t.Fatal(err)
	}
	fs := store.FeedState{Name: feeds.UbuntuFeed, Gen: gen, LastAttempt: now, LastSuccess: now, LastChange: now, Records: 6,
		Releases: []string{"22.04", "24.04"}}
	if err := st.CommitFeedImport(ctx, fs, nil); err != nil {
		t.Fatal(err)
	}
	m, err := match.New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), match.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Host(ctx, "id-ubuntu-01"); err != nil {
		t.Fatal(err)
	}
	return st
}

// An Ubuntu host is answered with Canonical's data, a Debian host with
// Debian's (ADR 0012).
func TestSearchCVEUbuntu(t *testing.T) {
	st := ubuntuFleet(t)
	byHost := func(r Result, host string) Match {
		t.Helper()
		for _, m := range r.Matches {
			if m.Host == host && m.Container == "" {
				return m
			}
		}
		t.Fatalf("%s: no match in %q", host, lines(r))
		return Match{}
	}

	r := run(t, st, actiontest.OpenSSLCVE)
	if m := byHost(r, "ubuntu-01"); m.State != StateFixNotInstallable || !strings.HasPrefix(m.Detail, "fixed in 3.0.13-0ubuntu3.5") {
		t.Errorf("standard fix: %+v", m)
	}
	if len(r.CVE.Ubuntu) != 1 || r.CVE.Ubuntu[0].FixedVersion != "3.0.13-0ubuntu3.5" || len(r.CVE.Debian) != 1 {
		t.Errorf("cve: %+v", r.CVE)
	}

	// Ubuntu's backport is older than the installed version: fixed.
	r = run(t, st, actiontest.OpenSSLBackport)
	if m := byHost(r, "ubuntu-01"); m.State != StateFixed ||
		m.Detail != "fixed in 3.0.13-0ubuntu3.2 (Ubuntu backport to 24.04); installed 3.0.13-0ubuntu3.4" {
		t.Errorf("backport: %+v", m)
	}

	// Fixed only in Ubuntu Pro; Debian's tracker does not list it, also
	// for ubuntu-01's Debian container.
	r = run(t, st, ubuntuPHP)
	if m := byHost(r, "ubuntu-01"); m.State != StateFixNotInstallable || !strings.Contains(m.Detail, "fix only via Ubuntu Pro (ESM)") {
		t.Errorf("Pro only: %+v", m)
	}
	if u := unknown(r)["Debian's tracker does not list "+ubuntuPHP]; !slices.Equal(u, []string{"app-01", "db-01", "ubuntu-01/web", "web-01", "web-02"}) {
		t.Errorf("Debian hosts: %+v", r.Unknown)
	}
	// The header names the distribution that does not list it, from the
	// API (the UI said "Debian's tracker" for every fleet); a package
	// match names its host's distribution.
	if !slices.Equal(r.CVE.NotListed, []string{"Debian's tracker does not list it"}) || byHost(r, "ubuntu-01").Distribution != "Ubuntu" {
		t.Errorf("not listed %q, distribution %q", r.CVE.NotListed, byHost(r, "ubuntu-01").Distribution)
	}

	// Debian lists libxml2, Canonical does not list the CVE: unknown on
	// Ubuntu, never "not installed".
	r = run(t, st, actiontest.LibxmlUndetermined)
	if u := unknown(r)["Canonical's data does not list "+actiontest.LibxmlUndetermined]; !slices.Equal(u, []string{"ubuntu-01"}) || r.NotInstalled != 0 {
		t.Errorf("not listed: %d %+v", r.NotInstalled, r.Unknown)
	}
	if !slices.Equal(r.CVE.NotListed, []string{"Canonical's data does not list it"}) {
		t.Errorf("not listed %q", r.CVE.NotListed)
	}
	for _, m := range r.Matches {
		if m.What == WhatPackage && m.Container == "" && m.Distribution != "Debian" {
			t.Errorf("%s: distribution %q", m.Host, m.Distribution)
		}
	}

	// Canonical lists openssl for 22.04 only: absent for 24.04 is not
	// affected or not checked, which the data does not tell.
	r = run(t, st, ubuntuJammy)
	if m := byHost(r, "ubuntu-01"); m.State != StateUnknown || !strings.Contains(m.Detail, "but not in 24.04 (not affected, or not checked") {
		t.Errorf("other release: %+v", m)
	}

	// Kernel CVEs, by the running kernel's variant (linux): its open
	// finding, fixed by the running build, and no data where the CVE does
	// not list linux in 24.04 (decided 2026-12-19). Never "not installed".
	r = run(t, st, ubuntuKernel)
	if m := byHost(r, "ubuntu-01"); m.Source != "linux" || m.State != StateFixNotInstallable || len(r.CVE.UbuntuKernel) != 1 {
		t.Errorf("kernel finding: %+v %+v", m, r.CVE)
	}
	r = run(t, st, ubuntuKernelFixed)
	if m := byHost(r, "ubuntu-01"); m.State != StateFixed || m.Detail != "fixed in 6.8.0-88.89; running kernel 6.8.0-90.91" ||
		m.Packages[0].Name != "linux-image-6.8.0-90-generic" {
		t.Errorf("kernel fixed: %+v", m)
	}
	r = run(t, st, ubuntuKernelOther)
	if u := unknown(r)["Canonical's data lists other kernel variants for this CVE, but not linux in 24.04 (not affected, or not checked: the data does not tell)"]; !slices.Equal(u, []string{"ubuntu-01"}) || r.NotInstalled != 0 {
		t.Errorf("other variant: %d %+v", r.NotInstalled, r.Unknown)
	}
	r = run(t, st, ubuntuKernelJammy)
	if u := unknown(r)["Canonical's data lists the kernel for this CVE, but not in 24.04 (not affected, or not checked: the data does not tell)"]; !slices.Equal(u, []string{"ubuntu-01"}) || r.NotInstalled != 0 {
		t.Errorf("other release: %d %+v", r.NotInstalled, r.Unknown)
	}

	// A package from another repository: not from Ubuntu.
	r = run(t, st, "php")
	if m := byHost(r, "ubuntu-01"); !strings.HasPrefix(m.Fix, "1 open advisory") {
		t.Errorf("php: %+v", m)
	}
}

// An Ubuntu container is answered with Canonical's data (M3b PR 5): its
// fix comes with the image, a fix only Ubuntu Pro has is in no public
// image, Ubuntu's backport counts as fixed, a release Canonical's data
// leaves out is unknown, and a kernel CVE is the host's.
func TestSearchUbuntuContainer(t *testing.T) {
	st := ubuntuFleetWith(t, func(s *model.Snapshot) {
		pkg := func(name, src, version string) model.Package {
			return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version, Status: "installed"}
		}
		s.Containers = append(s.Containers, model.Container{ID: "c3", Name: "api", Runtime: "docker", Image: "docker.io/library/ubuntu:24.04",
			ImageID: "sha256:3333cccc", State: "running", Inventory: &model.ContainerInventory{Status: model.StatusOK,
				OS: &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
				Packages: []model.Package{pkg("libssl3t64", "openssl", "3.0.13-0ubuntu3.4"), pkg("php8.3-cli", "php8.3", "8.3.6-0ubuntu0.24.04.2"),
					pkg("linux-libc-dev", "linux", "6.8.0-88.89")}}})
	})
	api := func(r Result) Match {
		t.Helper()
		for _, m := range r.Matches {
			if m.Container == "api" {
				return m
			}
		}
		t.Fatalf("api: no match in %q", lines(r))
		return Match{}
	}

	r := run(t, st, actiontest.OpenSSLCVE)
	if m := api(r); m.State != StateFixImageUbuntu || m.Distribution != "Ubuntu" ||
		m.Detail != "installed 3.0.13-0ubuntu3.4, fixed in 3.0.13-0ubuntu3.5; fixed in Ubuntu: pull or rebuild the image (container packages are not upgraded in place)" {
		t.Errorf("standard fix: %+v", m)
	}
	if r.Answer == nil || !strings.Contains(r.Answer.Text, "pull or rebuild the image (fixed in Ubuntu) on 1 container") ||
		!strings.Contains(r.Answer.Text, "pull or rebuild the image (fixed in Debian) on 1 container") {
		t.Errorf("answer: %+v", r.Answer)
	}

	r = run(t, st, actiontest.OpenSSLBackport)
	if m := api(r); m.State != StateFixed || m.Detail != "fixed in 3.0.13-0ubuntu3.2 (Ubuntu backport to 24.04); installed 3.0.13-0ubuntu3.4" {
		t.Errorf("backport: %+v", m)
	}

	// Fixed only in Ubuntu Pro: no fix for the container, never "pull or
	// rebuild".
	r = run(t, st, ubuntuPHP)
	if m := api(r); m.State != StateNoFix || !strings.Contains(m.Detail, "fix only via Ubuntu Pro (ESM): not in the public images") {
		t.Errorf("Pro only: %+v", m)
	}

	r = run(t, st, ubuntuJammy)
	if m := api(r); m.State != StateUnknown || !strings.Contains(m.Detail, "but not in 24.04 (not affected, or not checked") {
		t.Errorf("other release: %+v", m)
	}

	// The kernel is the host's: linux-libc-dev in the container says
	// nothing.
	r = run(t, st, ubuntuKernel)
	for _, m := range r.Matches {
		if m.Container == "api" {
			t.Errorf("kernel CVE in a container: %+v", m)
		}
	}

	r = run(t, st, "openssl")
	if m := api(r); m.Fix != "1 open advisory: fixed in Ubuntu for 1 (pull or rebuild the image)" {
		t.Errorf("name search: %+v", m)
	}
}

// A container whose distribution's data does not list the CVE is unknown,
// with its distribution's wording, as a host of that distribution is:
// never silent, which reads as "not affected" (ROADMAP v0.1). Here each
// container holds a package of the CVE's source that only the other
// distribution lists.
func TestSearchContainerCVENotListed(t *testing.T) {
	st := ubuntuFleetWith(t, func(s *model.Snapshot) {
		pkg := func(name, src, version string) model.Package {
			return model.Package{Name: name, Arch: "amd64", Version: version, SourceName: src, SourceVersion: version, Status: "installed"}
		}
		web := &s.Containers[0].Inventory.Packages // debian:bookworm
		*web = append(*web, pkg("php8.3-cli", "php8.3", "8.3.14-1~deb12u1"))
		s.Containers = append(s.Containers, model.Container{ID: "c3", Name: "api", Runtime: "docker", Image: "docker.io/library/ubuntu:24.04",
			ImageID: "sha256:3333cccc", State: "running", Inventory: &model.ContainerInventory{Status: model.StatusOK,
				OS:       &model.OSRelease{ID: "ubuntu", VersionID: "24.04", VersionCodename: "noble"},
				Packages: []model.Package{pkg("libxml2", "libxml2", "2.9.14+dfsg-1.3ubuntu3")}}})
	})
	noMatch := func(t *testing.T, r Result) {
		t.Helper()
		for _, m := range r.Matches {
			if m.Container == "web" && m.Source == "php8.3" || m.Container == "api" && m.Source == "libxml2" {
				t.Errorf("a source the container's data does not list: %+v", m)
			}
		}
	}
	tests := []struct {
		name, cve, reason string
		where             []string
		answer            string
	}{
		// Canonical lists php8.3, Debian's tracker does not list the CVE.
		{"debian", ubuntuPHP, "Debian's tracker does not list " + ubuntuPHP,
			[]string{"app-01", "db-01", "ubuntu-01/web", "web-01", "web-02"},
			"Action needed on 1 host: fix not installable · unknown on 5 hosts and 2 containers"},
		// Debian lists libxml2, Canonical's data does not list the CVE.
		{"ubuntu", actiontest.LibxmlUndetermined, "Canonical's data does not list " + actiontest.LibxmlUndetermined,
			[]string{"ubuntu-01", "ubuntu-01/api"}, "Cannot tell yet: unconfirmed on 4, unknown on 2 hosts and 2 containers"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := run(t, st, tt.cve)
			if u := unknown(r)[tt.reason]; !slices.Equal(u, tt.where) {
				t.Errorf("%s: %q, want %q (all %+v)", tt.reason, u, tt.where, r.Unknown)
			}
			noMatch(t, r)
			wantAnswer(t, r, r.Answer.Level, tt.answer)
			// No finding in a container, so no image action carries it:
			// the matcher, like the search, has no row to match.
			open, err := st.WhereOpenFindings(t.Context(), nil, tt.cve)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range open {
				if f.Scope != 0 {
					t.Errorf("container finding: %+v", f)
				}
			}
		})
	}

	// Neither distribution lists it: each container says its own.
	r := run(t, st, "CVE-2099-9999")
	if u := unknown(r)["Debian's tracker does not list CVE-2099-9999"]; !slices.Equal(u,
		[]string{"app-01", "db-01", "new-01", "ubuntu-01/web", "web-01", "web-02"}) {
		t.Errorf("Debian: %q (all %+v)", u, r.Unknown)
	}
	if u := unknown(r)["Canonical's data does not list CVE-2099-9999"]; !slices.Equal(u, []string{"ubuntu-01", "ubuntu-01/api"}) {
		t.Errorf("Ubuntu: %q (all %+v)", u, r.Unknown)
	}
	if u := unknown(r)[reasonContainerPkgs]; !slices.Equal(u, []string{"ubuntu-01/cache"}) {
		t.Errorf("not collected: %q (all %+v)", u, r.Unknown)
	}
	wantAnswer(t, r, AnswerOpen, "Cannot tell yet: unknown on 6 hosts and 3 containers")

	// A kernel CVE Canonical lists: the Ubuntu container has no kernel of
	// its own and says nothing; the Debian one is unknown, as Debian hosts.
	r = run(t, st, ubuntuKernel)
	if u := unknown(r)["Debian's tracker does not list "+ubuntuKernel]; !slices.Contains(u, "ubuntu-01/web") || slices.Contains(u, "ubuntu-01/api") {
		t.Errorf("kernel: %q (all %+v)", u, r.Unknown)
	}
}
