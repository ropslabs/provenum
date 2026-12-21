package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Reads for the "where does it run?" search (M4 step 2.4, ADR 0015). They
// cover the active hosts only (archived hosts are left out) and read
// across hosts by name, so each is one indexed query.

// writePackageUsers replaces a host's package users when they changed.
// A rematch after a feed import changes nothing here, so it writes nothing.
func writePackageUsers(ctx context.Context, tx *sql.Tx, hostID string, users PackageUsers) error {
	old, err := queryPackageUsers(ctx, tx, "WHERE asset_id = ?", hostID)
	if err != nil {
		return err
	}
	if samePackageUsers(old[hostID], users) {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM package_users WHERE asset_id = ?", hostID); err != nil {
		return fmt.Errorf("package users: %w", err)
	}
	if len(users) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, "INSERT INTO package_users (asset_id, package, used_by, kind) VALUES (?, ?, ?, ?)")
	if err != nil {
		return fmt.Errorf("package users: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	for _, pkg := range slices.Sorted(maps.Keys(users)) {
		seen := map[string]bool{}
		for _, u := range users[pkg] {
			if seen[u.Name] {
				continue
			}
			seen[u.Name] = true
			if _, err := stmt.ExecContext(ctx, hostID, pkg, u.Name, u.Kind); err != nil {
				return fmt.Errorf("package users %s: %w", pkg, err)
			}
		}
	}
	return nil
}

func samePackageUsers(a, b PackageUsers) bool {
	norm := func(p PackageUsers) map[string]string {
		out := make(map[string]string, len(p))
		for pkg, us := range p {
			names := make([]string, 0, len(us))
			for _, u := range us {
				names = append(names, u.Kind+"\x00"+u.Name)
			}
			slices.Sort(names)
			out[pkg] = strings.Join(slices.Compact(names), "\x01")
		}
		return out
	}
	return maps.Equal(norm(a), norm(b))
}

// queryPackageUsers reads package users: host -> package -> users.
func queryPackageUsers(ctx context.Context, q querier, where string, args ...any) (map[string]PackageUsers, error) {
	rows, err := q.QueryContext(ctx, "SELECT asset_id, package, used_by, kind FROM package_users "+where+
		" ORDER BY asset_id, package, used_by", args...)
	if err != nil {
		return nil, fmt.Errorf("package users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]PackageUsers{}
	for rows.Next() {
		var host, pkg string
		var u PackageUser
		if err := rows.Scan(&host, &pkg, &u.Name, &u.Kind); err != nil {
			return nil, fmt.Errorf("package users: %w", err)
		}
		if out[host] == nil {
			out[host] = PackageUsers{}
		}
		out[host][pkg] = append(out[host][pkg], u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("package users: %w", err)
	}
	return out, nil
}

// activeHosts restricts a query to the hosts that are not archived.
const activeHosts = "asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)"

// inList returns "(?, ?, …)" and the arguments for values.
func inList(values []string) (string, []any) {
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = v
	}
	return "(?" + strings.Repeat(", ?", len(values)-1) + ")", args
}

// HostComponent is a package of a host (Scope 0) or of one of its
// containers (Scope: the container workload's ID).
type HostComponent struct {
	HostID string
	Scope  int64
	Component
}

// ComponentQuery selects packages for the search: by binary or source
// name (a GLOB pattern when Glob), or by source names. Versioned also
// selects the name followed by a version of digits and dots, alone or
// after a hyphen ("php" selects php8.2, not php8.2-cli; "postgresql"
// selects postgresql-16).
type ComponentQuery struct {
	Name      string
	Glob      bool
	Versioned bool
	Sources   []string
}

// WhereComponents implements Store.
func (s *SQLite) WhereComponents(ctx context.Context, q ComponentQuery) ([]HostComponent, error) {
	query, args := componentsQuery(q)
	rows, err := s.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("components: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []HostComponent
	for rows.Next() {
		var c HostComponent
		var first int64
		if err := rows.Scan(&c.HostID, &c.Scope, &c.Kind, &c.Name, &c.Arch, &c.Version, &c.SourceName, &c.SourceVersion,
			&c.Status, &first); err != nil {
			return nil, fmt.Errorf("components: %w", err)
		}
		c.FirstSeen = time.Unix(first, 0).UTC()
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("components: %w", err)
	}
	return out, nil
}

// componentsQuery is WhereComponents' SQL: one SELECT per condition,
// joined by UNION, so that each uses the index on name or on source_name.
// Joined by OR in one SELECT, an equality and a GLOB made SQLite read
// every package row through the index on kind alone: 8 s at 1,000 hosts
// with their containers (1.6 million rows, M4 step 2 acceptance), 8 ms as
// a UNION. A GLOB with a literal prefix becomes a range on the index.
func componentsQuery(q ComponentQuery) (string, []any) {
	type cond struct {
		sql  string
		args []any
	}
	var conds []cond
	switch {
	case len(q.Sources) > 0:
		in, a := inList(q.Sources)
		conds = []cond{{"source_name IN " + in, a}}
	case q.Glob:
		conds = []cond{{"name GLOB ?", []any{q.Name}}, {"source_name GLOB ?", []any{q.Name}}}
	case q.Versioned:
		// The name followed by digits and dots only: php8.2, not
		// php8.2-cli (checked on the index entries, before the row is read).
		// A binary name may end in t64 (libssl3t64, the 64-bit time_t
		// rename): those GLOBs keep more, which the caller filters.
		conds = []cond{{"name = ?", []any{q.Name}}, {"source_name = ?", []any{q.Name}}, {"name = ?", []any{q.Name + "t64"}}}
		for _, sep := range []string{"", "-"} {
			v, rest := globQuote(q.Name)+sep+"[0-9]*", globQuote(q.Name)+sep+"[0-9]*[^0-9.]*"
			conds = append(conds, cond{"name GLOB ? AND name NOT GLOB ?", []any{v, rest}},
				cond{"source_name GLOB ? AND source_name NOT GLOB ?", []any{v, rest}},
				cond{"name GLOB ?", []any{globQuote(q.Name) + sep + "[0-9]*t64"}})
		}
	default:
		conds = []cond{{"name = ?", []any{q.Name}}, {"source_name = ?", []any{q.Name}}, {"name = ?", []any{q.Name + "t64"}}}
	}
	selects := make([]string, len(conds))
	var args []any
	for i, c := range conds {
		selects[i] = `SELECT asset_id, scope, kind, name, arch, version, source_name, source_version, status, first_seen
		FROM components WHERE kind = 'deb' AND ` + c.sql + " AND " + activeHosts
		args = append(args, c.args...)
	}
	return strings.Join(selects, "\nUNION ") + "\nORDER BY asset_id, scope, name, arch", args
}

// globQuote escapes GLOB's special characters in a literal name.
func globQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '*', '?', '[':
			b.WriteString("[" + string(r) + "]")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// WherePackageUsers implements Store.
func (s *SQLite) WherePackageUsers(ctx context.Context, packages []string) (map[string]PackageUsers, error) {
	if len(packages) == 0 {
		return map[string]PackageUsers{}, nil
	}
	out := map[string]PackageUsers{}
	for len(packages) > 0 {
		n := min(len(packages), 500)
		in, args := inList(packages[:n])
		packages = packages[n:]
		part, err := queryPackageUsers(ctx, s.r, "WHERE package IN "+in+" AND "+activeHosts, args...)
		if err != nil {
			return nil, err
		}
		for h, us := range part {
			if out[h] == nil {
				out[h] = PackageUsers{}
			}
			maps.Copy(out[h], us)
		}
	}
	return out, nil
}

// WherePackageOrigins implements Store.
func (s *SQLite) WherePackageOrigins(ctx context.Context, packages []string) (map[string][]PackageOrigin, error) {
	out := map[string][]PackageOrigin{}
	for len(packages) > 0 {
		n := min(len(packages), 500)
		in, args := inList(packages[:n])
		packages = packages[n:]
		if err := eachPackageOrigin(ctx, s.r, "WHERE name IN "+in+" AND "+activeHosts, args, func(host string, o PackageOrigin) {
			out[host] = append(out[host], o)
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PackageOriginsByHost implements Store.
func (s *SQLite) PackageOriginsByHost(ctx context.Context, hostID string) ([]PackageOrigin, error) {
	var out []PackageOrigin
	err := eachPackageOrigin(ctx, s.r, "WHERE asset_id = ?", []any{hostID}, func(_ string, o PackageOrigin) {
		out = append(out, o)
	})
	return out, err
}

func eachPackageOrigin(ctx context.Context, q querier, where string, args []any, fn func(host string, o PackageOrigin)) error {
	rows, err := q.QueryContext(ctx, "SELECT asset_id, scope, name, arch, kind, origin, basis FROM package_origins "+where+
		" ORDER BY asset_id, scope, name, arch", args...)
	if err != nil {
		return fmt.Errorf("package origins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var host string
		var o PackageOrigin
		if err := rows.Scan(&host, &o.Scope, &o.Name, &o.Arch, &o.Kind, &o.Origin, &o.Basis); err != nil {
			return fmt.Errorf("package origins: %w", err)
		}
		fn(host, o)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("package origins: %w", err)
	}
	return nil
}

// WhereUsedBy implements Store.
func (s *SQLite) WhereUsedBy(ctx context.Context, pattern string, glob bool) (map[string]PackageUsers, error) {
	op := "="
	if glob {
		op = "GLOB"
	}
	return queryPackageUsers(ctx, s.r, "WHERE used_by "+op+" ? AND kind <> 'other' AND "+activeHosts, pattern)
}

// HostWorkload is a unit or container of a host.
type HostWorkload struct {
	HostID string
	Workload
}

// WhereWorkloads implements Store.
func (s *SQLite) WhereWorkloads(ctx context.Context, kind string, names []string, glob bool) ([]HostWorkload, error) {
	cond, args := "", []any{kind}
	if len(names) > 0 {
		op := "="
		if glob {
			op = "GLOB"
		}
		parts := make([]string, len(names))
		for i, n := range names {
			parts[i] = "name " + op + " ?"
			args = append(args, n)
		}
		cond = " AND (" + strings.Join(parts, " OR ") + ")"
	}
	//nolint:gosec // G202: cond is built from fixed parts with placeholders only
	rows, err := s.r.QueryContext(ctx, `SELECT asset_id, `+workloadCols+` FROM workloads WHERE kind = ?`+cond+` AND `+activeHosts+
		` ORDER BY asset_id, name`, args...)
	if err != nil {
		return nil, fmt.Errorf("workloads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []HostWorkload
	for rows.Next() {
		var w HostWorkload
		wl, err := scanWorkload(rows, &w.HostID)
		if err != nil {
			return nil, err
		}
		w.Workload = wl
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workloads: %w", err)
	}
	return out, nil
}

// FindingBrief is what the search counts of an open finding: no reasons,
// binaries or usage, whose JSON made reading the findings of a source on
// 1,000 hosts take most of a package search (M4 step 2 acceptance).
type FindingBrief struct {
	ID          int64
	HostID      string
	Scope       int64
	Ecosystem   string
	Source      string
	Advisory    string
	State       string
	Unconfirmed string
	Restart     bool // the fix is installed; something still runs the old code
	Reboot      bool
}

// WhereOpenFindingBriefs implements Store.
func (s *SQLite) WhereOpenFindingBriefs(ctx context.Context, sources []string) ([]FindingBrief, error) {
	var out []FindingBrief
	for len(sources) > 0 {
		n := min(len(sources), 500)
		in, args := inList(sources[:n])
		sources = sources[n:]
		//nolint:gosec // G202: in is a list of placeholders
		rows, err := s.r.QueryContext(ctx, `SELECT id, asset_id, scope, ecosystem, source, advisory, state, unconfirmed,
			restart <> '[]', reboot FROM findings WHERE source IN `+in+` AND closed_at IS NULL AND `+activeHosts+
			` ORDER BY scope, ecosystem, source, advisory`, args...)
		if err != nil {
			return nil, fmt.Errorf("findings: %w", err)
		}
		for rows.Next() {
			var f FindingBrief
			if err := rows.Scan(&f.ID, &f.HostID, &f.Scope, &f.Ecosystem, &f.Source, &f.Advisory, &f.State, &f.Unconfirmed,
				&f.Restart, &f.Reboot); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("findings: %w", err)
			}
			out = append(out, f)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("findings: %w", err)
		}
	}
	return out, nil
}

// WhereOpenFindings implements Store.
func (s *SQLite) WhereOpenFindings(ctx context.Context, sources []string, advisory string) ([]Finding, error) {
	var out []Finding
	if advisory != "" {
		fs, err := queryFindings(ctx, s.r, "WHERE advisory = ? AND closed_at IS NULL AND "+activeHosts, advisory)
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
	}
	for len(sources) > 0 {
		n := min(len(sources), 500)
		in, args := inList(sources[:n])
		sources = sources[n:]
		fs, err := queryFindings(ctx, s.r, "WHERE source IN "+in+" AND closed_at IS NULL AND "+activeHosts, args...)
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
	}
	return out, nil
}

// DebianAdvisoryRows implements Store.
func (s *SQLite) DebianAdvisoryRows(ctx context.Context, advisory string) ([]DebianAdvisory, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT release, source, advisory, status, fixed_version, urgency, nodsa, nodsa_reason,
			next_point_update, repo_version FROM feed_debian
		WHERE advisory = ? AND gen = (SELECT gen FROM feed_state WHERE name = 'debian-tracker') ORDER BY release, source`, advisory)
	if err != nil {
		return nil, fmt.Errorf("read Debian advisories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []DebianAdvisory
	for rows.Next() {
		var a DebianAdvisory
		if err := rows.Scan(&a.Release, &a.Source, &a.Advisory, &a.Status, &a.FixedVersion, &a.Urgency,
			&a.NoDSA, &a.NoDSAReason, &a.NextPointUpdate, &a.RepoVersion); err != nil {
			return nil, fmt.Errorf("read Debian advisories: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Debian advisories: %w", err)
	}
	return out, nil
}

// UbuntuAdvisoryRows implements Store.
func (s *SQLite) UbuntuAdvisoryRows(ctx context.Context, advisory string) ([]UbuntuAdvisory, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT release, source, advisory, pro, fixed_version, priority FROM feed_ubuntu
		WHERE advisory = ? AND gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') ORDER BY release, source, pro`, advisory)
	if err != nil {
		return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
	}
	return scanUbuntuAdvisories(rows)
}

// UbuntuAdvisoriesOf implements Store. One read transaction keeps the
// generation the same across the batches.
func (s *SQLite) UbuntuAdvisoriesOf(ctx context.Context, advisories []string) ([]UbuntuAdvisory, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var out []UbuntuAdvisory
	for rest := advisories; len(rest) > 0; {
		batch := rest[:min(len(rest), 500)]
		rest = rest[len(batch):]
		list, err := json.Marshal(batch)
		if err != nil {
			return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT release, source, advisory, pro, fixed_version, priority FROM feed_ubuntu
			WHERE advisory IN (SELECT value FROM json_each(?)) AND gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv')`,
			string(list))
		if err != nil {
			return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
		}
		rs, err := scanUbuntuAdvisories(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	slices.SortFunc(out, func(a, b UbuntuAdvisory) int {
		return cmp.Or(strings.Compare(a.Release, b.Release), strings.Compare(a.Source, b.Source),
			strings.Compare(a.Advisory, b.Advisory), boolCmp(a.Pro, b.Pro))
	})
	return out, nil
}

// boolCmp orders false before true.
func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// UbuntuKernelAdvisoryRows implements Store.
func (s *SQLite) UbuntuKernelAdvisoryRows(ctx context.Context, advisory string) ([]UbuntuKernelAdvisory, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT release, advisory, pro, priority, variants FROM feed_ubuntu_kernel
		WHERE advisory = ? AND gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') ORDER BY release, pro`, advisory)
	if err != nil {
		return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []UbuntuKernelAdvisory
	for rows.Next() {
		var a UbuntuKernelAdvisory
		var variants string
		if err := rows.Scan(&a.Release, &a.Advisory, &a.Pro, &a.Priority, &variants); err != nil {
			return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
		}
		if a.Variants, err = DecodeKernelVariants(variants); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
	}
	return out, nil
}
