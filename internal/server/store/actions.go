package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// Action kinds (ARCHITECTURE §3): for hosts, and for the images of
// containers.
const (
	ActionPackageUpgrade = "package-upgrade"
	ActionServiceRestart = "service-restart"
	ActionHostReboot     = "host-reboot"
	ActionOSMigration    = "os-migration"
	// ActionAptSources: the host's package sources keep a published fix
	// from being installable; Variant names the cause.
	ActionAptSources = "apt-sources"
	// ActionImageRefresh: pull an upstream image again and recreate its
	// containers; ActionImageRebuild: rebuild an own image (images.own, or
	// built locally). Their targets are containers (ActionTarget.Container).
	ActionImageRefresh = "image-refresh"
	ActionImageRebuild = "image-rebuild"
)

// Variants of apt-sources (ADR 0010, decided 2026-12-08).
const (
	AptRefresh     = "refresh"      // apt lists older than apt_lists_max_age
	AptAddSecurity = "add-security" // no security repository
	AptEnableESM   = "enable-esm"   // fix only via Ubuntu Pro (M3b)
)

// ImageUbuntuPro is the variant of image-rebuild for fixes only Ubuntu Pro
// has in Ubuntu containers: rebuild with Ubuntu Pro attached, or move to a
// newer base release (M3b PR 7b, decided 2026-12-21).
const ImageUbuntuPro = "ubuntu-pro"

// Action states.
const (
	ActionOpen   = "open"
	ActionClosed = "closed"
)

// Action is a group of findings (or a host state) that one fix resolves,
// across its targets (ARCHITECTURE §3, §5.4).
type Action struct {
	ID      string // derived from Key
	Key     string // grouping key, never the set of hosts
	Kind    string
	Variant string // apt-sources: the cause (AptRefresh, ...); "" otherwise
	// Title says what and where ("Upgrade openssl · 3 hosts"); Effect,
	// the line under it, what it achieves ("closes 3 CVEs, 1 known
	// exploited", "23 fixes waiting"). Both name no single advisory
	// (ADR 0014).
	Title    string
	Effect   string
	Priority int      // 0 (P0) to 3 (P3)
	Reasons  []string // why this priority, always with its basis
	Impact   []string // restarts or reboots it causes
	// NotClosed: the advisories open on its targets that it does not
	// close, counted per cause ("10 CVEs: no fix in Debian yet").
	NotClosed []string
	// Closes is how many advisories it closes of the Advisories open on
	// its targets ("closes 2 of 3 CVEs"); both 0 for non-vulnerability
	// actions.
	Closes, Advisories int
	// InUse is how many targets use what it fixes; it orders actions within
	// a priority.
	InUse     int
	Targets   []ActionTarget
	Status    string
	OpenedAt  time.Time
	UpdatedAt time.Time
	ClosedAt  time.Time // zero: open
}

// ActionTarget is one host of an action, or one container of an image
// action (its host and name).
type ActionTarget struct {
	HostID    string   `json:"host_id"`
	Container string   `json:"container,omitempty"`
	Priority  int      `json:"priority"`
	Findings  []int64  `json:"findings,omitempty"`
	Detail    []string `json:"detail,omitempty"` // plain English, e.g. "openssl 3.0.23-1~deb12u1 from bookworm-security"
	// Packages: what a package-upgrade installs on the target, the
	// installed binary packages of the source (ARCHITECTURE §3), sorted.
	Packages []PackageUpgrade `json:"packages,omitempty"`
}

// PackageUpgrade is one installed binary package and the version apt
// would upgrade it to (its candidate). For the kernel it is the meta
// package (linux-image-amd64): a fix comes as a new image package.
type PackageUpgrade struct {
	Name string `json:"name"`
	Arch string `json:"arch"`
	From string `json:"from"`
	To   string `json:"to"`
}

// ActionID derives an action's ID from its grouping key.
func ActionID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "a" + hex.EncodeToString(sum[:])[:11]
}

// ActionChanges counts what ApplyActions changed.
type ActionChanges struct {
	Opened, Changed, Closed int
}

const actionCols = "id, key, kind, variant, title, effect, priority, reasons, impact, not_closed, closes, advisories, in_use, targets, status, opened_at, updated_at, closed_at"

// ApplyActions implements Store. Only the actions of want are read in
// full; the others are only listed by key, to close those in scope.
func (s *SQLite) ApplyActions(ctx context.Context, want []Action, inScope func(key string) bool, now time.Time) (ActionChanges, error) {
	var ch ActionChanges
	if inScope == nil {
		inScope = func(string) bool { return true }
	}
	keys := make([]string, 0, len(want))
	for _, a := range want {
		keys = append(keys, a.Key)
	}
	keyList, err := json.Marshal(keys)
	if err != nil {
		return ch, fmt.Errorf("actions: %w", err)
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		ch = ActionChanges{}
		existing, err := queryActions(ctx, tx, "WHERE key IN (SELECT value FROM json_each(?))", string(keyList))
		if err != nil {
			return err
		}
		byKey := make(map[string]Action, len(existing))
		for _, a := range existing {
			byKey[a.Key] = a
		}
		seen := map[string]bool{}
		for _, a := range want {
			if seen[a.Key] {
				return fmt.Errorf("action key %q twice", a.Key)
			}
			if !inScope(a.Key) {
				return fmt.Errorf("action key %q outside the recomputed scope", a.Key)
			}
			seen[a.Key] = true
			a.ID, a.Status, a.ClosedAt, a.UpdatedAt = ActionID(a.Key), ActionOpen, time.Time{}, now
			old, ok := byKey[a.Key]
			switch {
			case !ok || old.Status == ActionClosed:
				a.OpenedAt = now
				ch.Opened++
			case sameAction(old, a):
				continue
			default:
				a.OpenedAt = old.OpenedAt
				ch.Changed++
			}
			if err := writeAction(ctx, tx, a); err != nil {
				return err
			}
		}
		open, err := openActionKeys(ctx, tx)
		if err != nil {
			return err
		}
		for _, key := range open {
			if seen[key] || !inScope(key) {
				continue
			}
			if _, err := tx.ExecContext(ctx, "UPDATE actions SET status = ?, updated_at = ?, closed_at = ? WHERE key = ?",
				ActionClosed, now.Unix(), now.Unix(), key); err != nil {
				return fmt.Errorf("close action %s: %w", key, err)
			}
			ch.Closed++
		}
		return nil
	})
	return ch, err
}

func openActionKeys(ctx context.Context, q querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, "SELECT key FROM actions WHERE status = 'open'")
	if err != nil {
		return nil, fmt.Errorf("open actions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("open actions: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("open actions: %w", err)
	}
	return out, nil
}

// ActionCounts counts open actions (ARCHITECTURE §6, level 0).
type ActionCounts struct {
	Open       int    `json:"open"`
	ByPriority [4]int `json:"by_priority"`
	Hosts      int    `json:"hosts"` // active hosts with at least one open action
	// AlertHosts: active hosts where an open action is P0 or P1 (an
	// alert, ADR 0015).
	AlertHosts int `json:"alert_hosts"`
	// AlertHostIDs are the IDs of AlertHosts, sorted.
	AlertHostIDs []string `json:"-"`
}

// ActionCounts implements Store.
func (s *SQLite) ActionCounts(ctx context.Context) (ActionCounts, error) {
	var c ActionCounts
	const active = `json_each(a.targets) t ON t.value ->> '$.host_id' IN (SELECT id FROM hosts WHERE archived_at IS NULL)`
	rows, err := s.r.QueryContext(ctx, `SELECT a.priority, COUNT(DISTINCT a.id) FROM actions a JOIN `+active+`
		WHERE a.status = 'open' GROUP BY a.priority`)
	if err != nil {
		return c, fmt.Errorf("action counts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var p, n int
		if err := rows.Scan(&p, &n); err != nil {
			return c, fmt.Errorf("action counts: %w", err)
		}
		if p >= 0 && p < len(c.ByPriority) {
			c.ByPriority[p] = n
			c.Open += n
		}
	}
	if err := rows.Err(); err != nil {
		return c, fmt.Errorf("action counts: %w", err)
	}
	err = s.r.QueryRowContext(ctx, `SELECT COUNT(DISTINCT t.value ->> '$.host_id') FROM actions a JOIN `+active+`
		WHERE a.status = 'open'`).Scan(&c.Hosts)
	if err != nil {
		return c, fmt.Errorf("action counts: %w", err)
	}
	alerts, err := s.r.QueryContext(ctx, `SELECT DISTINCT t.value ->> '$.host_id' FROM actions a JOIN `+active+`
		WHERE a.status = 'open' AND a.priority <= 1 AND t.value ->> '$.priority' <= 1 ORDER BY 1`)
	if err != nil {
		return c, fmt.Errorf("action counts: %w", err)
	}
	defer func() { _ = alerts.Close() }()
	for alerts.Next() {
		var id string
		if err := alerts.Scan(&id); err != nil {
			return c, fmt.Errorf("action counts: %w", err)
		}
		c.AlertHostIDs = append(c.AlertHostIDs, id)
	}
	if err := alerts.Err(); err != nil {
		return c, fmt.Errorf("action counts: %w", err)
	}
	c.AlertHosts = len(c.AlertHostIDs)
	return c, nil
}

// sameAction compares what an action says, not its times.
func sameAction(a, b Action) bool {
	a.OpenedAt, a.UpdatedAt, a.ClosedAt = time.Time{}, time.Time{}, time.Time{}
	b.OpenedAt, b.UpdatedAt, b.ClosedAt = time.Time{}, time.Time{}, time.Time{}
	norm := func(a *Action) {
		if len(a.Reasons) == 0 {
			a.Reasons = nil
		}
		if len(a.Impact) == 0 {
			a.Impact = nil
		}
		if len(a.NotClosed) == 0 {
			a.NotClosed = nil
		}
		if len(a.Targets) == 0 {
			a.Targets = nil
		}
		a.Targets = append([]ActionTarget(nil), a.Targets...)
		for i := range a.Targets {
			if len(a.Targets[i].Findings) == 0 {
				a.Targets[i].Findings = nil
			}
			if len(a.Targets[i].Detail) == 0 {
				a.Targets[i].Detail = nil
			}
			if len(a.Targets[i].Packages) == 0 {
				a.Targets[i].Packages = nil
			}
		}
	}
	norm(&a)
	norm(&b)
	return reflect.DeepEqual(a, b)
}

func writeAction(ctx context.Context, tx *sql.Tx, a Action) error {
	reasons, err := jsonArray(a.Reasons)
	if err != nil {
		return err
	}
	impact, err := jsonArray(a.Impact)
	if err != nil {
		return err
	}
	notClosed, err := jsonArray(a.NotClosed)
	if err != nil {
		return err
	}
	targets, err := jsonArray(a.Targets)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(a.Targets))
	for _, t := range a.Targets {
		ids = append(ids, t.HostID)
	}
	hosts, err := jsonArray(ids)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO actions (`+actionCols+`, hosts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
		ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, variant = excluded.variant, title = excluded.title, effect = excluded.effect, priority = excluded.priority,
		reasons = excluded.reasons, impact = excluded.impact, not_closed = excluded.not_closed, closes = excluded.closes, advisories = excluded.advisories,
		in_use = excluded.in_use, targets = excluded.targets, status = excluded.status, opened_at = excluded.opened_at,
		updated_at = excluded.updated_at, closed_at = NULL, hosts = excluded.hosts`,
		a.ID, a.Key, a.Kind, a.Variant, a.Title, a.Effect, a.Priority, reasons, impact, notClosed, a.Closes, a.Advisories, a.InUse, targets, a.Status,
		a.OpenedAt.Unix(), a.UpdatedAt.Unix(), hosts)
	if err != nil {
		return fmt.Errorf("write action %s: %w", a.Key, err)
	}
	return nil
}

// Actions implements Store. Open actions come first, by priority, then by
// how many targets use what they fix, then by number of targets.
func (s *SQLite) Actions(ctx context.Context, closed bool) ([]Action, error) {
	where := "WHERE status = 'open'"
	if closed {
		where = ""
	}
	return queryActions(ctx, s.r, where)
}

// ActionsBrief implements Store.
func (s *SQLite) ActionsBrief(ctx context.Context, closed bool) ([]Action, error) {
	where := "WHERE status = 'open'"
	if closed {
		where = ""
	}
	return selectActions(ctx, s.r, true, where)
}

// ActionByID implements Store.
func (s *SQLite) ActionByID(ctx context.Context, id string) (Action, error) {
	out, err := queryActions(ctx, s.r, "WHERE id = ?", id)
	if err != nil {
		return Action{}, err
	}
	if len(out) == 0 {
		return Action{}, ErrNotFound
	}
	return out[0], nil
}

// OpenActionsOfKind implements Store.
func (s *SQLite) OpenActionsOfKind(ctx context.Context, kind string) ([]Action, error) {
	return queryActions(ctx, s.r, "WHERE status = 'open' AND kind = ?", kind)
}

func queryActions(ctx context.Context, q querier, where string, args ...any) ([]Action, error) {
	return selectActions(ctx, q, false, where, args...)
}

// selectActions reads actions; brief reads only the host IDs of the
// targets (Targets then have HostID only).
func selectActions(ctx context.Context, q querier, brief bool, where string, args ...any) ([]Action, error) {
	cols := actionCols
	if brief {
		cols = strings.Replace(actionCols, "targets", "hosts", 1)
	}
	rows, err := q.QueryContext(ctx, "SELECT "+cols+" FROM actions "+where+
		" ORDER BY status = 'closed', priority, in_use DESC, json_array_length(hosts) DESC, key", args...)
	if err != nil {
		return nil, fmt.Errorf("actions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Action
	for rows.Next() {
		var a Action
		var reasons, impact, notClosed, targets string
		var opened, updated int64
		var closed sql.NullInt64
		if err := rows.Scan(&a.ID, &a.Key, &a.Kind, &a.Variant, &a.Title, &a.Effect, &a.Priority, &reasons, &impact, &notClosed, &a.Closes, &a.Advisories,
			&a.InUse, &targets, &a.Status, &opened, &updated, &closed); err != nil {
			return nil, fmt.Errorf("actions: %w", err)
		}
		var hosts []string
		target := any(&a.Targets)
		if brief {
			target = &hosts
		}
		for _, f := range []struct {
			s string
			v any
		}{{reasons, &a.Reasons}, {impact, &a.Impact}, {notClosed, &a.NotClosed}, {targets, target}} {
			if err := json.Unmarshal([]byte(f.s), f.v); err != nil {
				return nil, fmt.Errorf("action %s: %w", a.ID, err)
			}
		}
		for _, h := range hosts {
			a.Targets = append(a.Targets, ActionTarget{HostID: h})
		}
		a.OpenedAt, a.UpdatedAt = time.Unix(opened, 0).UTC(), time.Unix(updated, 0).UTC()
		if closed.Valid {
			a.ClosedAt = time.Unix(closed.Int64, 0).UTC()
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("actions: %w", err)
	}
	return out, nil
}
