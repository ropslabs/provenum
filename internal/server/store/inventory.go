package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Asset is what the latest ingested snapshots say about a host (ADR 0007).
type Asset struct {
	HostID           string
	Hostname         string
	MachineID        string // not unique: cloned VMs share it
	BootID           string
	Arch             string
	OSID             string
	OSVersionID      string
	OSCodename       string
	OSPrettyName     string
	KernelRunning    string
	KernelNewest     string
	RunningIsNewest  *bool // nil: unknown
	RebootRequired   bool
	CollectorVersion string
	CollectorRoot    bool
	FirstSeen        time.Time
	// LastSeen is when the server received the latest ingested snapshot.
	LastSeen time.Time
	// CollectedAt is the latest snapshot's collected_at, by the host's
	// clock; ClockSkew is CollectedAt - LastSeen (plausibility only).
	CollectedAt time.Time
	ClockSkew   time.Duration
	// SnapshotHash is the sha256 of the raw snapshot last ingested.
	SnapshotHash []byte
	// InventoryOS is the OS (OSKey) when dpkg last succeeded: the stored
	// packages belong to it. Empty when not recorded.
	InventoryOS string
}

// OSKey identifies an OS release, e.g. "debian 12 bookworm".
func OSKey(id, versionID, codename string) string {
	return strings.Join(strings.Fields(id+" "+versionID+" "+codename), " ")
}

// Workload kinds.
const (
	WorkloadUnit      = "unit"
	WorkloadContainer = "container"
)

// Workload is a systemd unit or a container on an asset.
type Workload struct {
	ID              int64
	Kind            string // unit, container
	Key             string // unit: name; container: runtime/ID
	Name            string
	UnitType        string
	State           string
	SubState        string
	Package         string // unit: owner of the ExecStart binary (name:arch)
	Runtime         string
	Image           string
	ImageID         string
	RepoDigests     []string
	ComposeProject  string
	ComposeService  string
	OSID            string // container OS
	OSVersionID     string
	OSCodename      string // container: VERSION_CODENAME of its os-release
	InventoryStatus string // container: status of its package inventory
	InventoryError  string
	// ImageMeta: container: the versions its image declares (allowlisted
	// variables and OCI labels, model.ImageMeta).
	ImageMeta []ImageMeta
	// FirstSeen is when the workload was first ingested. How current it is
	// follows from the coverage of its collector (systemd, containers.*).
	FirstSeen time.Time
}

// ImageMeta is one version declaration of a container's image: an
// allowlisted variable of its configuration (kind env) or an OCI label.
type ImageMeta struct {
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Component is an installed package of the host or of a container.
type Component struct {
	Kind          string // deb
	Name          string
	Arch          string
	Version       string
	SourceName    string
	SourceVersion string
	Status        string // dpkg state
	FirstSeen     time.Time
}

// Ref is the component's key within its scope: "name:arch".
func (c Component) Ref() string { return c.Name + ":" + c.Arch }

// LoadedVersion is a version of a host package kept for a restart (ADR
// 0013 amendment): the oldest version whose replaced files a running host
// process still maps. Ingest keeps it; the matcher opens the advisories of
// that version which the installed one fixes, with "restart needed".
type LoadedVersion struct {
	Name          string
	Arch          string
	Version       string
	SourceName    string
	SourceVersion string
	// ReplacedAt is the receipt time of the snapshot that first showed a
	// newer version.
	ReplacedAt time.Time
}

// Ref is the package's key: "name:arch".
func (l LoadedVersion) Ref() string { return l.Name + ":" + l.Arch }

// Coverage is what is known about an asset from one collector.
type Coverage struct {
	Collector   string
	Status      string // ok, failed, unsupported, skipped
	Error       string
	Warnings    int
	LastRun     time.Time
	LastSuccess time.Time // zero: never
	Failures    int       // consecutive failed runs
	Hash        []byte    // of the section last ingested from an ok run
}

// Journal subjects and changes.
const (
	SubjectPackage   = "package"
	SubjectUnit      = "unit"
	SubjectContainer = "container"
	SubjectOS        = "os"
	SubjectKernel    = "kernel"

	ChangeBaseline = "baseline"
	ChangeAdded    = "added"
	ChangeRemoved  = "removed"
	ChangeChanged  = "changed"
)

// JournalEntry is one observed inventory change.
type JournalEntry struct {
	ID         int64
	HostID     string
	HostName   string    // filled on read
	ObservedAt time.Time // when the server received the snapshot that showed the change
	RecordedAt time.Time
	Subject    string
	Workload   string // container name for container packages
	Change     string
	Name       string
	OldValue   string
	NewValue   string
}

// JournalQuery selects journal entries, newest first.
type JournalQuery struct {
	HostID string    // "" for all hosts
	Name   string    // exact name, e.g. a package name; "" for all
	Since  time.Time // zero for no bound
	Limit  int
}

// Inventory reads an asset's current rows inside an ingest transaction.
type Inventory interface {
	// Asset returns nil if the host has never been ingested.
	Asset() (*Asset, error)
	Coverage() (map[string]Coverage, error)
	// Workloads returns the workloads of a kind by key.
	Workloads(kind string) (map[string]Workload, error)
	// Components returns the packages of the host (scope 0) or of a
	// container workload (its ID), by Ref.
	Components(scope int64) (map[string]Component, error)
	// Loaded returns the host's versions kept for a restart, by Ref.
	Loaded() (map[string]LoadedVersion, error)
}

// ComponentChange adds, updates or removes one component. Container is the
// container workload's key, "" for the host; it may be a workload upserted
// in the same InventoryChanges.
type ComponentChange struct {
	Container string
	Remove    bool
	Component Component
}

// InventoryChanges are written in the transaction that read the Inventory.
type InventoryChanges struct {
	Asset           Asset
	Coverage        []Coverage // upserted
	Workloads       []Workload // upserted by kind and key
	RemoveWorkloads []Workload // by kind and key, with their components
	Components      []ComponentChange
	Journal         []JournalEntry
	// Loaded replaces the host's versions kept for a restart when not nil.
	Loaded *[]LoadedVersion
}

type txInventory struct {
	ctx    context.Context //nolint:containedctx // lives for one transaction
	tx     *sql.Tx
	hostID string
}

func (t txInventory) Asset() (*Asset, error) {
	a, err := scanAsset(t.tx.QueryRowContext(t.ctx, "SELECT "+assetCols+" FROM assets WHERE host_id = ?", t.hostID))
	if errors.Is(err, ErrNotFound) {
		return nil, nil //nolint:nilnil // nil asset: never ingested
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (t txInventory) Coverage() (map[string]Coverage, error) {
	list, err := queryCoverage(t.ctx, t.tx, t.hostID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Coverage, len(list))
	for _, c := range list {
		out[c.Collector] = c
	}
	return out, nil
}

func (t txInventory) Workloads(kind string) (map[string]Workload, error) {
	list, err := queryWorkloads(t.ctx, t.tx, t.hostID, kind)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Workload, len(list))
	for _, w := range list {
		out[w.Key] = w
	}
	return out, nil
}

func (t txInventory) Components(scope int64) (map[string]Component, error) {
	list, err := queryComponents(t.ctx, t.tx, t.hostID, scope)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Component, len(list))
	for _, c := range list {
		out[c.Ref()] = c
	}
	return out, nil
}

func (t txInventory) Loaded() (map[string]LoadedVersion, error) {
	rows, err := t.tx.QueryContext(t.ctx, `SELECT name, arch, version, source_name, source_version, replaced_at
		FROM loaded_versions WHERE asset_id = ?`, t.hostID)
	if err != nil {
		return nil, fmt.Errorf("loaded versions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]LoadedVersion{}
	for rows.Next() {
		var l LoadedVersion
		var at int64
		if err := rows.Scan(&l.Name, &l.Arch, &l.Version, &l.SourceName, &l.SourceVersion, &at); err != nil {
			return nil, fmt.Errorf("loaded versions: %w", err)
		}
		l.ReplacedAt = time.Unix(at, 0).UTC()
		out[l.Ref()] = l
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("loaded versions: %w", err)
	}
	return out, nil
}

// querier is satisfied by *sql.DB and *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Ingest implements Store.
func (s *SQLite) Ingest(ctx context.Context, hostID string, fn func(Inventory) (*InventoryChanges, error)) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM hosts WHERE id = ?", hostID).Scan(&n); err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		ch, err := fn(txInventory{ctx: ctx, tx: tx, hostID: hostID})
		if err != nil || ch == nil {
			return err
		}
		return applyInventory(ctx, tx, hostID, ch)
	})
}

func applyInventory(ctx context.Context, tx *sql.Tx, hostID string, ch *InventoryChanges) error {
	a := ch.Asset
	_, err := tx.ExecContext(ctx, `INSERT INTO assets (`+assetCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (host_id) DO UPDATE SET hostname = excluded.hostname, machine_id = excluded.machine_id,
		boot_id = excluded.boot_id, arch = excluded.arch, os_id = excluded.os_id, os_version_id = excluded.os_version_id,
		os_codename = excluded.os_codename, os_pretty_name = excluded.os_pretty_name, kernel_running = excluded.kernel_running,
		kernel_newest = excluded.kernel_newest, running_is_newest = excluded.running_is_newest,
		reboot_required = excluded.reboot_required, collector_version = excluded.collector_version,
		collector_root = excluded.collector_root, last_seen = excluded.last_seen, collected_at = excluded.collected_at,
		clock_skew = excluded.clock_skew, snapshot_hash = excluded.snapshot_hash, inventory_os = excluded.inventory_os`,
		hostID, a.Hostname, a.MachineID, a.BootID, a.Arch, a.OSID, a.OSVersionID, a.OSCodename, a.OSPrettyName,
		a.KernelRunning, a.KernelNewest, nullBool(a.RunningIsNewest), a.RebootRequired, a.CollectorVersion,
		a.CollectorRoot, a.FirstSeen.Unix(), a.LastSeen.Unix(), a.CollectedAt.Unix(), int64(a.ClockSkew/time.Second), a.SnapshotHash, a.InventoryOS)
	if err != nil {
		return fmt.Errorf("ingest asset: %w", err)
	}

	ids := map[string]int64{} // container key -> workload ID
	for _, w := range ch.Workloads {
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO workloads (asset_id, kind, key, name, unit_type, state, sub_state, package,
			runtime, image, image_id, repo_digests, compose_project, compose_service, os_id, os_version_id,
			inventory_status, inventory_error, first_seen, os_codename, image_meta)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, kind, key) DO UPDATE SET name = excluded.name, unit_type = excluded.unit_type,
			state = excluded.state, sub_state = excluded.sub_state, package = excluded.package, runtime = excluded.runtime,
			image = excluded.image, image_id = excluded.image_id, repo_digests = excluded.repo_digests,
			compose_project = excluded.compose_project, compose_service = excluded.compose_service,
			os_id = excluded.os_id, os_version_id = excluded.os_version_id, inventory_status = excluded.inventory_status,
			inventory_error = excluded.inventory_error, os_codename = excluded.os_codename, image_meta = excluded.image_meta
			RETURNING id`,
			hostID, w.Kind, w.Key, w.Name, w.UnitType, w.State, w.SubState, w.Package, w.Runtime, w.Image, w.ImageID,
			jsonList(w.RepoDigests), w.ComposeProject, w.ComposeService, w.OSID, w.OSVersionID, w.InventoryStatus,
			w.InventoryError, w.FirstSeen.Unix(), w.OSCodename, jsonImageMeta(w.ImageMeta)).Scan(&id)
		if err != nil {
			return fmt.Errorf("ingest workload %s: %w", w.Name, err)
		}
		if w.Kind == WorkloadContainer {
			ids[w.Key] = id
		}
	}
	for _, w := range ch.RemoveWorkloads {
		var id int64
		err := tx.QueryRowContext(ctx, "DELETE FROM workloads WHERE asset_id = ? AND kind = ? AND key = ? RETURNING id",
			hostID, w.Kind, w.Key).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("ingest: remove workload %s: %w", w.Name, err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM components WHERE asset_id = ? AND scope = ?", hostID, id); err != nil {
			return fmt.Errorf("ingest: remove packages of %s: %w", w.Name, err)
		}
	}

	scopeOf := func(container string) (int64, error) {
		if container == "" {
			return 0, nil
		}
		if id, ok := ids[container]; ok {
			return id, nil
		}
		var id int64
		err := tx.QueryRowContext(ctx, "SELECT id FROM workloads WHERE asset_id = ? AND kind = ? AND key = ?",
			hostID, WorkloadContainer, container).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("container %s: %w", container, err)
		}
		ids[container] = id
		return id, nil
	}
	del, err := tx.PrepareContext(ctx, "DELETE FROM components WHERE asset_id = ? AND scope = ? AND kind = ? AND name = ? AND arch = ?")
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	defer func() { _ = del.Close() }()
	up, err := tx.PrepareContext(ctx, `INSERT INTO components (asset_id, scope, kind, name, arch, version, source_name,
		source_version, status, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (asset_id, scope, kind, name, arch) DO UPDATE SET version = excluded.version,
		source_name = excluded.source_name, source_version = excluded.source_version, status = excluded.status`)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	defer func() { _ = up.Close() }()
	for _, c := range ch.Components {
		scope, err := scopeOf(c.Container)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		p := c.Component
		if c.Remove {
			_, err = del.ExecContext(ctx, hostID, scope, p.Kind, p.Name, p.Arch)
		} else {
			_, err = up.ExecContext(ctx, hostID, scope, p.Kind, p.Name, p.Arch, p.Version, p.SourceName, p.SourceVersion,
				p.Status, p.FirstSeen.Unix())
		}
		if err != nil {
			return fmt.Errorf("ingest package %s: %w", p.Ref(), err)
		}
	}

	for _, c := range ch.Coverage {
		_, err := tx.ExecContext(ctx, `INSERT INTO coverage (asset_id, collector, status, error, warnings, last_run,
			last_success, failures, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (asset_id, collector) DO UPDATE SET status = excluded.status, error = excluded.error,
			warnings = excluded.warnings, last_run = excluded.last_run, last_success = excluded.last_success,
			failures = excluded.failures, hash = excluded.hash`,
			hostID, c.Collector, c.Status, c.Error, c.Warnings, c.LastRun.Unix(), nullTime(c.LastSuccess), c.Failures, c.Hash)
		if err != nil {
			return fmt.Errorf("ingest coverage %s: %w", c.Collector, err)
		}
	}
	if err := replaceLoaded(ctx, tx, hostID, ch.Loaded); err != nil {
		return err
	}
	return insertJournal(ctx, tx, hostID, ch.Journal)
}

// replaceLoaded replaces the host's versions kept for a restart, if list
// is not nil.
func replaceLoaded(ctx context.Context, tx *sql.Tx, hostID string, list *[]LoadedVersion) error {
	if list == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM loaded_versions WHERE asset_id = ?", hostID); err != nil {
		return fmt.Errorf("ingest loaded versions: %w", err)
	}
	for _, l := range *list {
		_, err := tx.ExecContext(ctx, `INSERT INTO loaded_versions (asset_id, name, arch, version, source_name,
			source_version, replaced_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			hostID, l.Name, l.Arch, l.Version, l.SourceName, l.SourceVersion, l.ReplacedAt.Unix())
		if err != nil {
			return fmt.Errorf("ingest loaded version %s: %w", l.Ref(), err)
		}
	}
	return nil
}

func insertJournal(ctx context.Context, tx *sql.Tx, hostID string, entries []JournalEntry) error {
	if len(entries) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO journal (asset_id, observed_at, recorded_at, subject, workload, change,
		name, old_value, new_value) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	for _, j := range entries {
		if _, err := stmt.ExecContext(ctx, hostID, j.ObservedAt.Unix(), j.RecordedAt.Unix(), j.Subject, j.Workload,
			j.Change, j.Name, j.OldValue, j.NewValue); err != nil {
			return fmt.Errorf("journal: %w", err)
		}
	}
	return nil
}

// RecordCollectFailure implements Store.
func (s *SQLite) RecordCollectFailure(ctx context.Context, hostID string, at time.Time, msg string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE coverage SET status = 'failed', error = ?, warnings = 0, last_run = ?,
			failures = failures + 1 WHERE asset_id = ?`, msg, at.Unix(), hostID)
		if err != nil {
			return fmt.Errorf("record collect failure: %w", err)
		}
		return nil
	})
}

const assetCols = `host_id, hostname, machine_id, boot_id, arch, os_id, os_version_id, os_codename, os_pretty_name,
	kernel_running, kernel_newest, running_is_newest, reboot_required, collector_version, collector_root, first_seen, last_seen,
	collected_at, clock_skew, snapshot_hash, inventory_os`

func scanAsset(row scanner) (Asset, error) {
	var a Asset
	var newest sql.NullBool
	var first, last, collected, skew int64
	err := row.Scan(&a.HostID, &a.Hostname, &a.MachineID, &a.BootID, &a.Arch, &a.OSID, &a.OSVersionID, &a.OSCodename,
		&a.OSPrettyName, &a.KernelRunning, &a.KernelNewest, &newest, &a.RebootRequired, &a.CollectorVersion,
		&a.CollectorRoot, &first, &last, &collected, &skew, &a.SnapshotHash, &a.InventoryOS)
	if errors.Is(err, sql.ErrNoRows) {
		return Asset{}, ErrNotFound
	}
	if err != nil {
		return Asset{}, fmt.Errorf("read asset: %w", err)
	}
	if newest.Valid {
		a.RunningIsNewest = &newest.Bool
	}
	a.FirstSeen, a.LastSeen = time.Unix(first, 0).UTC(), time.Unix(last, 0).UTC()
	a.CollectedAt, a.ClockSkew = time.Unix(collected, 0).UTC(), time.Duration(skew)*time.Second
	return a, nil
}

func queryCoverage(ctx context.Context, q querier, hostID string) ([]Coverage, error) {
	rows, err := q.QueryContext(ctx, `SELECT collector, status, error, warnings, last_run, last_success, failures, hash
		FROM coverage WHERE asset_id = ? ORDER BY collector`, hostID)
	if err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Coverage
	for rows.Next() {
		c, err := scanCoverage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	return out, nil
}

func scanCoverage(row scanner, extra ...any) (Coverage, error) {
	var c Coverage
	var run int64
	var success sql.NullInt64
	dest := append([]any{&c.Collector, &c.Status, &c.Error, &c.Warnings, &run, &success, &c.Failures, &c.Hash}, extra...)
	if err := row.Scan(dest...); err != nil {
		return Coverage{}, fmt.Errorf("coverage: %w", err)
	}
	c.LastRun = time.Unix(run, 0).UTC()
	if success.Valid {
		c.LastSuccess = time.Unix(success.Int64, 0).UTC()
	}
	return c, nil
}

const workloadCols = `id, kind, key, name, unit_type, state, sub_state, package, runtime, image, image_id, repo_digests,
	compose_project, compose_service, os_id, os_version_id, inventory_status, inventory_error, first_seen, os_codename, image_meta`

func queryWorkloads(ctx context.Context, q querier, hostID, kind string) ([]Workload, error) {
	query := "SELECT " + workloadCols + " FROM workloads WHERE asset_id = ?"
	args := []any{hostID}
	if kind != "" {
		query += " AND kind = ?"
		args = append(args, kind)
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY kind, name, key", args...)
	if err != nil {
		return nil, fmt.Errorf("workloads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Workload
	for rows.Next() {
		w, err := scanWorkload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workloads: %w", err)
	}
	return out, nil
}

// scanWorkload scans prefix, then the workloadCols.
func scanWorkload(row scanner, prefix ...any) (Workload, error) {
	var w Workload
	var digests, meta string
	var first int64
	dest := slices.Concat(prefix, []any{&w.ID, &w.Kind, &w.Key, &w.Name, &w.UnitType, &w.State, &w.SubState, &w.Package, &w.Runtime,
		&w.Image, &w.ImageID, &digests, &w.ComposeProject, &w.ComposeService, &w.OSID, &w.OSVersionID,
		&w.InventoryStatus, &w.InventoryError, &first, &w.OSCodename, &meta})
	if err := row.Scan(dest...); err != nil {
		return Workload{}, fmt.Errorf("workloads: %w", err)
	}
	if err := json.Unmarshal([]byte(digests), &w.RepoDigests); err != nil {
		return Workload{}, fmt.Errorf("workload %s digests: %w", w.Name, err)
	}
	if err := json.Unmarshal([]byte(meta), &w.ImageMeta); err != nil {
		return Workload{}, fmt.Errorf("workload %s image meta: %w", w.Name, err)
	}
	if len(w.ImageMeta) == 0 {
		w.ImageMeta = nil
	}
	w.FirstSeen = time.Unix(first, 0).UTC()
	return w, nil
}

func jsonImageMeta(v []ImageMeta) string {
	if v == nil {
		v = []ImageMeta{}
	}
	b, _ := json.Marshal(v) // plain strings always marshal
	return string(b)
}

func queryComponents(ctx context.Context, q querier, hostID string, scope int64) ([]Component, error) {
	rows, err := q.QueryContext(ctx, `SELECT kind, name, arch, version, source_name, source_version, status, first_seen
		FROM components WHERE asset_id = ? AND scope = ? ORDER BY kind, name, arch`, hostID, scope)
	if err != nil {
		return nil, fmt.Errorf("components: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Component
	for rows.Next() {
		var c Component
		var first int64
		if err := rows.Scan(&c.Kind, &c.Name, &c.Arch, &c.Version, &c.SourceName, &c.SourceVersion, &c.Status, &first); err != nil {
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

// AssetByHost implements Store.
func (s *SQLite) AssetByHost(ctx context.Context, hostID string) (Asset, error) {
	return scanAsset(s.r.QueryRowContext(ctx, "SELECT "+assetCols+" FROM assets WHERE host_id = ?", hostID))
}

// ListAssets implements Store.
func (s *SQLite) ListAssets(ctx context.Context) (map[string]Asset, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+assetCols+" FROM assets")
	if err != nil {
		return nil, fmt.Errorf("assets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]Asset{}
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out[a.HostID] = a
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("assets: %w", err)
	}
	return out, nil
}

// CoverageByHost implements Store.
func (s *SQLite) CoverageByHost(ctx context.Context, hostID string) ([]Coverage, error) {
	return queryCoverage(ctx, s.r, hostID)
}

// ListCoverage implements Store.
func (s *SQLite) ListCoverage(ctx context.Context) (map[string][]Coverage, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT collector, status, error, warnings, last_run, last_success, failures, hash,
		asset_id FROM coverage ORDER BY asset_id, collector`)
	if err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Coverage{}
	for rows.Next() {
		var host string
		c, err := scanCoverage(rows, &host)
		if err != nil {
			return nil, err
		}
		out[host] = append(out[host], c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	return out, nil
}

// WorkloadsByHost implements Store.
func (s *SQLite) WorkloadsByHost(ctx context.Context, hostID string) ([]Workload, error) {
	return queryWorkloads(ctx, s.r, hostID, "")
}

// ComponentsByHost implements Store.
func (s *SQLite) ComponentsByHost(ctx context.Context, hostID string, scope int64) ([]Component, error) {
	return queryComponents(ctx, s.r, hostID, scope)
}

// SharedMachineIDs implements Store.
func (s *SQLite) SharedMachineIDs(ctx context.Context) (map[string][]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT a.host_id, b.host_id FROM assets a JOIN assets b
		ON a.machine_id = b.machine_id AND a.host_id <> b.host_id WHERE a.machine_id <> '' ORDER BY a.host_id, b.host_id`)
	if err != nil {
		return nil, fmt.Errorf("machine ids: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			return nil, fmt.Errorf("machine ids: %w", err)
		}
		out[a] = append(out[a], b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("machine ids: %w", err)
	}
	return out, nil
}

// Journal implements Store.
func (s *SQLite) Journal(ctx context.Context, q JournalQuery) ([]JournalEntry, error) {
	query := `SELECT j.id, j.asset_id, h.name, j.observed_at, j.recorded_at, j.subject, j.workload, j.change, j.name,
		j.old_value, j.new_value FROM journal j JOIN hosts h ON h.id = j.asset_id WHERE 1 = 1`
	var args []any
	if q.HostID != "" {
		query += " AND j.asset_id = ?"
		args = append(args, q.HostID)
	}
	if q.Name != "" {
		query += " AND j.name = ?"
		args = append(args, q.Name)
	}
	if !q.Since.IsZero() {
		query += " AND j.observed_at >= ?"
		args = append(args, q.Since.Unix())
	}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	query += " ORDER BY j.observed_at DESC, j.id DESC LIMIT ?"
	args = append(args, q.Limit)
	rows, err := s.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []JournalEntry
	for rows.Next() {
		var j JournalEntry
		var observed, recorded int64
		if err := rows.Scan(&j.ID, &j.HostID, &j.HostName, &observed, &recorded, &j.Subject, &j.Workload, &j.Change,
			&j.Name, &j.OldValue, &j.NewValue); err != nil {
			return nil, fmt.Errorf("journal: %w", err)
		}
		j.ObservedAt, j.RecordedAt = time.Unix(observed, 0).UTC(), time.Unix(recorded, 0).UTC()
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	return out, nil
}

// PruneJournal implements Store.
func (s *SQLite) PruneJournal(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM journal WHERE observed_at < ?", before.Unix())
		if err != nil {
			return fmt.Errorf("prune journal: %w", err)
		}
		n, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("prune journal: %w", err)
		}
		return nil
	})
	return n, err
}

func nullBool(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
