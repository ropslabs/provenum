package store

import (
	"context"
	"fmt"
)

// ContainerCounts counts what a container holds for the Assets view: its
// packages, those not from the distribution by origin, and its open
// findings.
type ContainerCounts struct {
	Packages int
	// Origins: packages not from the distribution, per origin ("nginx",
	// "apt.postgresql.org", "Debian backports").
	Origins map[string]int
	// Open findings: distinct advisories, of them with a fix in the
	// distribution (pull or rebuild the image), and unconfirmed ones.
	Advisories  int
	Fixed       int
	Unconfirmed int
}

// SourceCount counts the open findings of one source package in a
// container.
type SourceCount struct {
	Ecosystem   string
	Source      string
	Advisories  int
	Fixed       int
	Unconfirmed int
}

// containerScopes joins a table with the containers of the active hosts.
const containerScopes = `workloads w JOIN %s t ON t.asset_id = w.asset_id AND t.scope = w.id
	WHERE w.kind = 'container' AND w.asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)`

// ContainerCounts implements Store.
func (s *SQLite) ContainerCounts(ctx context.Context) (map[int64]ContainerCounts, error) {
	out := map[int64]ContainerCounts{}
	get := func(id int64) ContainerCounts { return out[id] }
	//nolint:gosec // G201: the table names are fixed
	rows, err := s.r.QueryContext(ctx, `SELECT w.id, COUNT(*) FROM `+fmt.Sprintf(containerScopes, "components")+` GROUP BY w.id`)
	if err != nil {
		return nil, fmt.Errorf("container packages: %w", err)
	}
	if err := eachRow(rows, func() error {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		c := get(id)
		c.Packages = n
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("container packages: %w", err)
	}

	//nolint:gosec // G201: the table names are fixed
	rows, err = s.r.QueryContext(ctx, `SELECT w.id, CASE t.kind WHEN 'backports' THEN 'Debian backports' ELSE t.origin END, COUNT(*)
		FROM `+fmt.Sprintf(containerScopes, "package_origins")+` GROUP BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("container origins: %w", err)
	}
	if err := eachRow(rows, func() error {
		var id int64
		var origin string
		var n int
		if err := rows.Scan(&id, &origin, &n); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		c := get(id)
		if c.Origins == nil {
			c.Origins = map[string]int{}
		}
		c.Origins[origin] = n
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("container origins: %w", err)
	}

	//nolint:gosec // G201: the table names are fixed
	rows, err = s.r.QueryContext(ctx, `SELECT w.id,
		COUNT(DISTINCT CASE WHEN t.unconfirmed = '' THEN t.advisory END),
		COUNT(DISTINCT CASE WHEN t.unconfirmed = '' AND t.state <> 'affected' THEN t.advisory END),
		COUNT(DISTINCT CASE WHEN t.unconfirmed <> '' THEN t.advisory END)
		FROM `+fmt.Sprintf(containerScopes, "findings")+` AND t.closed_at IS NULL GROUP BY w.id`)
	if err != nil {
		return nil, fmt.Errorf("container findings: %w", err)
	}
	if err := eachRow(rows, func() error {
		var id int64
		var adv, fixed, unc int
		if err := rows.Scan(&id, &adv, &fixed, &unc); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		c := get(id)
		c.Advisories, c.Fixed, c.Unconfirmed = adv, fixed, unc
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("container findings: %w", err)
	}
	return out, nil
}

// ContainerSources implements Store: most fixed in the distribution
// first, then most advisories.
func (s *SQLite) ContainerSources(ctx context.Context, hostID string, scope int64) ([]SourceCount, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT ecosystem, source,
		COUNT(DISTINCT CASE WHEN unconfirmed = '' THEN advisory END),
		COUNT(DISTINCT CASE WHEN unconfirmed = '' AND state <> 'affected' THEN advisory END),
		COUNT(DISTINCT CASE WHEN unconfirmed <> '' THEN advisory END)
		FROM findings WHERE asset_id = ? AND scope = ? AND scope <> 0 AND closed_at IS NULL
		GROUP BY ecosystem, source ORDER BY 4 DESC, 3 DESC, source, ecosystem`, hostID, scope)
	if err != nil {
		return nil, fmt.Errorf("container sources: %w", err)
	}
	var out []SourceCount
	if err := eachRow(rows, func() error {
		var c SourceCount
		if err := rows.Scan(&c.Ecosystem, &c.Source, &c.Advisories, &c.Fixed, &c.Unconfirmed); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		out = append(out, c)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("container sources: %w", err)
	}
	return out, nil
}

// eachRow calls fn for each row, then closes the rows.
func eachRow(rows interface {
	Next() bool
	Err() error
	Close() error
}, fn func() error) error {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}
