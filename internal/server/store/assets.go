package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// HostCounts counts a host's workloads for the Assets view.
type HostCounts struct {
	Containers int `json:"containers"`
	Running    int `json:"running"`  // containers running
	Services   int `json:"services"` // active service units
	// Processes: running processes outside units that use the host's
	// packages (procmaps, as the matcher recorded them; hosts without
	// systemd run nginx and sshd this way), sorted.
	Processes []string `json:"processes,omitempty"`
}

// HostCounts implements Store. A host with neither workloads nor known
// processes is absent: nothing recorded, not zero.
func (s *SQLite) HostCounts(ctx context.Context) (map[string]HostCounts, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT asset_id,
		SUM(kind = 'container'), SUM(kind = 'container' AND state = 'running'),
		SUM(kind = 'unit' AND unit_type = 'service' AND state = 'active')
		FROM workloads GROUP BY asset_id`)
	if err != nil {
		return nil, fmt.Errorf("workload counts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]HostCounts{}
	for rows.Next() {
		var id string
		var c HostCounts
		if err := rows.Scan(&id, &c.Containers, &c.Running, &c.Services); err != nil {
			return nil, fmt.Errorf("workload counts: %w", err)
		}
		out[id] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workload counts: %w", err)
	}
	return out, s.addProcesses(ctx, out)
}

func (s *SQLite) addProcesses(ctx context.Context, out map[string]HostCounts) error {
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT asset_id, used_by FROM package_users WHERE kind = ?
		ORDER BY asset_id, used_by`, UserProcess)
	if err != nil {
		return fmt.Errorf("processes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return fmt.Errorf("processes: %w", err)
		}
		c := out[id]
		c.Processes = append(c.Processes, name)
		out[id] = c
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("processes: %w", err)
	}
	return nil
}

// AllHostUpdates implements Store.
func (s *SQLite) AllHostUpdates(ctx context.Context) (map[string]*HostUpdates, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT asset_id, json_extract(pending, '$.updates') FROM match_state
		WHERE asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)`)
	if err != nil {
		return nil, fmt.Errorf("host updates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]*HostUpdates{}
	for rows.Next() {
		var id string
		var raw sql.NullString
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("host updates: %w", err)
		}
		if !raw.Valid {
			continue // not computed
		}
		var u HostUpdates
		if err := json.Unmarshal([]byte(raw.String), &u); err != nil {
			return nil, fmt.Errorf("host updates of %s: %w", id, err)
		}
		out[id] = &u
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("host updates: %w", err)
	}
	return out, nil
}
