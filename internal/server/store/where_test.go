package store

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestPackageUsers: the match writes what uses the host's packages and
// why it is unknown; an archived host is left out of the search.
func TestPackageUsers(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	match := func(users *PackageUsers, unknown string) {
		t.Helper()
		err := s.MatchHost(ctx, "id-web-01", func(MatchView) (*FindingChanges, error) {
			return &FindingChanges{State: MatchState{HostID: "id-web-01", ComputedAt: t0, Status: MatchMatched, UsageUnknown: unknown},
				Users: users}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	users := PackageUsers{"libssl3": {{Name: "nginx.service", Kind: UserUnit}, {Name: "php-fpm8.2", Kind: UserProcess}},
		"libc6": {{Name: "other processes", Kind: UserOther}}}
	match(&users, "")
	got, err := s.WherePackageUsers(ctx, []string{"libssl3", "zlib1g"})
	if err != nil || len(got) != 1 || !slices.Equal(got["id-web-01"]["libssl3"], []PackageUser{{"nginx.service", UserUnit}, {"php-fpm8.2", UserProcess}}) {
		t.Fatalf("users = %+v, %v", got, err)
	}
	// "other processes" is no process name to search for.
	if byName, _ := s.WhereUsedBy(ctx, "other*", true); len(byName) != 0 {
		t.Errorf("other processes: %+v", byName)
	}
	if byName, _ := s.WhereUsedBy(ctx, "php-fpm*", true); len(byName["id-web-01"]) != 1 {
		t.Errorf("php-fpm*: %+v", byName)
	}
	states, _ := s.MatchStatesBrief(ctx)
	if states["id-web-01"].UsageUnknown != "" {
		t.Errorf("usage unknown %q", states["id-web-01"].UsageUnknown)
	}

	// procmaps failed: no users, and the reason.
	match(&PackageUsers{}, "use unknown (procmaps failed)")
	if got, _ := s.WherePackageUsers(ctx, []string{"libssl3"}); len(got) != 0 {
		t.Errorf("after failure: %+v", got)
	}
	states, _ = s.MatchStatesBrief(ctx)
	if states["id-web-01"].UsageUnknown != "use unknown (procmaps failed)" {
		t.Errorf("usage unknown %q", states["id-web-01"].UsageUnknown)
	}

	match(&users, "")
	if _, err := s.ArchiveHost(ctx, "web-01", AuditEntry{Actor: "t", Action: "host.archive", At: t0}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.WherePackageUsers(ctx, []string{"libssl3"}); len(got) != 0 {
		t.Errorf("archived host: %+v", got)
	}
}

// TestComponentsQueryUsesIndexes: every part of the package search reads
// through the index on name or source_name with more than kind, never
// every package row (8 s at 1,000 hosts before, M4 step 2 acceptance).
func TestComponentsQueryUsesIndexes(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	for name, q := range map[string]ComponentQuery{
		"exact":     {Name: "openssl"},
		"versioned": {Name: "php", Versioned: true},
		"glob":      {Name: "ngin*", Glob: true},
		"sources":   {Sources: []string{"openssl", "glibc"}},
	} {
		query, args := componentsQuery(q)
		rows, err := s.r.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		_ = rows.Close()
		searches := 0
		for _, d := range plan {
			if strings.Contains(d, " components ") || strings.HasSuffix(d, " components") {
				searches++
				if strings.HasPrefix(d, "SCAN") || strings.HasSuffix(d, "(kind=?)") {
					t.Errorf("%s: reads every package row: %q", name, d)
				}
			}
		}
		if searches == 0 {
			t.Errorf("%s: no search of components in the plan %q", name, plan)
		}
	}
}

// TestWhereOpenFindingBriefs: the brief rows carry what the search counts,
// restart from the stored list, and leave out closed findings.
func TestWhereOpenFindingBriefs(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	f := func(adv, state string) Finding {
		return Finding{HostID: "id-web-01", Ecosystem: "Debian:bookworm", Source: "openssl", Advisory: adv, State: state,
			Installed: "3.0.1-1", OpenedAt: t0, UpdatedAt: t0}
	}
	restart := f("CVE-2099-0002", FindingFixAvailable)
	restart.Restart = []string{"nginx.service"}
	reboot := f("CVE-2099-0003", FindingFixAvailable)
	reboot.Reboot = true
	unc := f("CVE-2099-0004", FindingAffected)
	unc.Unconfirmed = "Debian has not determined yet whether openssl is affected"
	closed := f("CVE-2099-0005", FindingFixAvailable)
	closed.ClosedAt = t0
	other := f("CVE-2099-0006", FindingAffected)
	other.Source = "curl"
	err := s.MatchHost(ctx, "id-web-01", func(MatchView) (*FindingChanges, error) {
		return &FindingChanges{State: MatchState{HostID: "id-web-01", ComputedAt: t0, Status: MatchMatched},
			Findings: []Finding{f("CVE-2099-0001", FindingFixAvailable), restart, reboot, unc, closed, other}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.WhereOpenFindingBriefs(ctx, []string{"openssl"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, b := range got {
		if b.ID == 0 || b.HostID != "id-web-01" || b.Ecosystem != "Debian:bookworm" || b.Source != "openssl" {
			t.Errorf("brief %+v", b)
		}
		lines = append(lines, fmt.Sprintf("%s %s restart=%v reboot=%v unconfirmed=%v", b.Advisory, b.State, b.Restart, b.Reboot, b.Unconfirmed != ""))
	}
	want := []string{
		"CVE-2099-0001 fix_available restart=false reboot=false unconfirmed=false",
		"CVE-2099-0002 fix_available restart=true reboot=false unconfirmed=false",
		"CVE-2099-0003 fix_available restart=false reboot=true unconfirmed=false",
		"CVE-2099-0004 affected restart=false reboot=false unconfirmed=true",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// TestMatchStateKernel: the running kernel of the latest match is kept for
// the where search; a host matched before it was recorded reads as zero.
func TestMatchStateKernel(t *testing.T) {
	ctx := t.Context()
	s, _ := openTest(t)
	addAsset(t, s, "web-01", "debian", "bookworm")
	addAsset(t, s, "web-02", "debian", "bookworm")
	k := KernelRun{Source: "linux", Version: "6.1.170-1", Exact: true, Image: "linux-image-6.1.0-49-amd64"}
	for id, kr := range map[string]KernelRun{"id-web-01": k, "id-web-02": {Unknown: "No Debian kernel package: kernel not checked"}} {
		if err := s.MatchHost(ctx, id, func(MatchView) (*FindingChanges, error) {
			return &FindingChanges{State: MatchState{HostID: id, ComputedAt: t0, Status: MatchMatched, Kernel: kr}}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	states, err := s.MatchStatesBrief(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(states["id-web-01"].Kernel, k) || states["id-web-02"].Kernel.Unknown != "No Debian kernel package: kernel not checked" {
		t.Errorf("kernels %+v, %+v", states["id-web-01"].Kernel, states["id-web-02"].Kernel)
	}
	if _, err := s.w.ExecContext(ctx, "UPDATE match_state SET kernel = '{}' WHERE asset_id = 'id-web-02'"); err != nil {
		t.Fatal(err)
	}
	if states, _ := s.MatchStatesBrief(ctx); !reflect.DeepEqual(states["id-web-02"].Kernel, KernelRun{}) {
		t.Errorf("before it was recorded: %+v", states["id-web-02"].Kernel)
	}
}
