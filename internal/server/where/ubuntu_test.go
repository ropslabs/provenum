package where

import (
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Advisories only Canonical's data lists.
const (
	ubuntuPHP    = "CVE-2099-0301" // php8.3, fixed only in Ubuntu Pro
	ubuntuJammy  = "CVE-2099-0302" // openssl in 22.04 only
	ubuntuKernel = "CVE-2099-0401" // the kernel only
)

// ubuntuFleet is fleet with Canonical's data for ubuntu-01 (24.04).
func ubuntuFleet(t *testing.T) store.Store {
	t.Helper()
	st := fleet(t)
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
	kernel := []store.UbuntuKernelAdvisory{{Release: "24.04", Advisory: ubuntuKernel, Priority: "high",
		Variants: map[string]store.UbuntuKernelFix{"linux": {FixedVersion: "6.8.0-91.92"}}}}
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

	// Fixed only in Ubuntu Pro; Debian's tracker does not list it.
	r = run(t, st, ubuntuPHP)
	if m := byHost(r, "ubuntu-01"); m.State != StateFixNotInstallable || !strings.Contains(m.Detail, "fix only via Ubuntu Pro (ESM)") {
		t.Errorf("Pro only: %+v", m)
	}
	if u := unknown(r)["Debian's tracker does not list "+ubuntuPHP]; !slices.Equal(u, []string{"app-01", "db-01", "web-01", "web-02"}) {
		t.Errorf("Debian hosts: %+v", r.Unknown)
	}

	// Debian lists libxml2, Canonical does not list the CVE: unknown on
	// Ubuntu, never "not installed".
	r = run(t, st, actiontest.LibxmlUndetermined)
	if u := unknown(r)["Canonical's data does not list "+actiontest.LibxmlUndetermined]; !slices.Equal(u, []string{"ubuntu-01"}) || r.NotInstalled != 0 {
		t.Errorf("not listed: %d %+v", r.NotInstalled, r.Unknown)
	}

	// Canonical lists openssl for 22.04 only: absent for 24.04 is not
	// affected or not checked, which the data does not tell.
	r = run(t, st, ubuntuJammy)
	if m := byHost(r, "ubuntu-01"); m.State != StateUnknown || !strings.Contains(m.Detail, "but not in 24.04 (not affected, or not checked") {
		t.Errorf("other release: %+v", m)
	}

	// A kernel CVE: unknown until Ubuntu's kernel is matched (M3b PR 3).
	r = run(t, st, ubuntuKernel)
	if u := unknown(r)[reasonUbuntuKernel]; !slices.Equal(u, []string{"ubuntu-01"}) || len(r.CVE.UbuntuKernel) != 1 {
		t.Errorf("kernel: %+v %+v", r.Unknown, r.CVE)
	}

	// A package from another repository: not from Ubuntu.
	r = run(t, st, "php")
	if m := byHost(r, "ubuntu-01"); !strings.HasPrefix(m.Fix, "1 open advisory") {
		t.Errorf("php: %+v", m)
	}
}
