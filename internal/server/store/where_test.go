package store

import (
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
