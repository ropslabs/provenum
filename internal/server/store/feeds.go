package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// FeedState is what the server knows about a feed's data and its last
// fetch (ADR 0011). Gen 0 means no data has been imported yet.
type FeedState struct {
	Name        string
	Gen         int64
	LastAttempt time.Time
	// LastSuccess is the last time the data was confirmed current: imported,
	// or unchanged at the source.
	LastSuccess time.Time
	// LastChange is when the current generation was imported.
	LastChange  time.Time
	LastError   string
	LastErrorAt time.Time

	// Of the current generation's download:
	ETag           string
	SourceModified time.Time // Last-Modified sent by the source
	SHA256         string    // of the bytes as downloaded
	Encoding       string    // "" or "gzip" (Content-Encoding of the download)
	Size           int64     // bytes as downloaded
	Records        int64
	Dropped        int64    // invalid records skipped
	Releases       []string // distribution releases in the data, sorted
	// ReleaseState is per release in Releases (feeds with releases).
	ReleaseState map[string]ReleaseState
	// Selected is the configured release selection the generation was
	// imported with; empty: the data selected the releases.
	Selected []string
	// DataVersion and DataDate are what the source says its data is, for
	// EPSS the model version and the date of the scores, for KEV the
	// catalog version and its release time; "" if nothing.
	DataVersion string
	DataDate    string
}

// EPSSScore is FIRST's EPSS score of one CVE.
type EPSSScore struct {
	CVE        string
	EPSS       float64 // probability of exploitation activity in the next 30 days
	Percentile float64
}

// ReleaseState is one release of a feed's current generation.
type ReleaseState struct {
	Records int64 `json:"records"`
	// MissingSince is set when the source no longer has the release: its
	// last good rows are kept, frozen (ADR 0011). It is when an import
	// first lacked it.
	MissingSince time.Time `json:"missing_since,omitzero"`
	// LastUsed is, for a frozen release, when an import last saw an
	// active host on it. Frozen data no host has used for 30 days is
	// dropped (ADR 0011).
	LastUsed time.Time `json:"last_used,omitzero"`
}

// Frozen reports whether the release's data is kept from an earlier import.
func (st FeedState) Frozen(release string) (since time.Time, frozen bool) {
	rs, ok := st.ReleaseState[release]
	return rs.MissingSince, ok && !rs.MissingSince.IsZero()
}

// SecuritySupport is one line of Debian's list of source packages with
// limited or ended security support in a release (debian-security-support).
type SecuritySupport struct {
	Release string // Debian major version, e.g. "12"
	Seq     int64  // line order: the first matching line decides
	// Pattern is a source package name or a regular expression that must
	// match the whole name (golang.*).
	Pattern string
	Status  string // non-supported, limited or supported
	// LastVersion and Ends: non-supported only; Ends is "" when the list
	// does not state the date.
	LastVersion string
	Ends        string
	Details     string
}

// KEVEntry is one entry of CISA's Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVE        string
	DateAdded  string // YYYY-MM-DD
	DueDate    string // YYYY-MM-DD or ""
	Ransomware bool   // known use in ransomware campaigns
	Vendor     string
	Product    string
	Name       string
	// CISA's texts, "" when the catalog has none (or one Provenum did not
	// accept): what the vulnerability is, what to do about it, and notes
	// (often vendor advisory links).
	ShortDescription string
	RequiredAction   string
	Notes            string
}

// DebianAdvisory is the Debian Security Tracker's status of one advisory
// for one source package in one release (ADR 0009).
type DebianAdvisory struct {
	Release  string // codename, e.g. bookworm
	Source   string // source package
	Advisory string // CVE-… or TEMP-…
	Status   string // resolved, open or undetermined
	// FixedVersion is set for resolved advisories; "0" means the release
	// was never affected.
	FixedVersion    string
	Urgency         string // e.g. not yet assigned, unimportant, low, medium, high, end-of-life
	NoDSA           string // the tracker's no-dsa note, "" if none
	NoDSAReason     string // "" (no-dsa), postponed or ignored
	NextPointUpdate bool   // the fix is scheduled for the next point release
	// RepoVersion is Debian's newest version of the source in the release
	// (its suite or its security suite), "" if the tracker names none.
	RepoVersion string
	// ProOnly is set on Ubuntu rows the matcher brings into this form
	// (match.UbuntuRows): the fix is only in Ubuntu Pro's ESM archives.
	ProOnly bool
}

// UbuntuAdvisory is one row of Canonical's OSV data for Ubuntu (ADR 0009):
// an advisory of a source package in one release, from the standard archive
// or from Ubuntu Pro's ESM archives.
type UbuntuAdvisory struct {
	Release  string // VERSION_ID, e.g. 24.04
	Source   string // source package
	Advisory string // CVE-…
	// Pro: the row comes from an Ubuntu Pro ecosystem (Ubuntu:Pro:24.04:LTS),
	// the ESM archives; its fix needs Ubuntu Pro.
	Pro bool
	// FixedVersion is the version that fixes it, "" while unfixed
	// (Canonical's needed, deferred, ignored, pending and needs-triage
	// cannot be told apart in the data).
	FixedVersion string
	// Priority is Ubuntu's priority: critical, high, medium, low or
	// negligible; "" if none.
	Priority string
}

// UbuntuKernelAdvisory is one advisory of the Ubuntu kernel in one release
// and archive, with every kernel variant Canonical lists for it (ADR 0009
// amendment, option B).
type UbuntuKernelAdvisory struct {
	Release  string // VERSION_ID, e.g. 24.04
	Advisory string // CVE-…
	Pro      bool   // from an Ubuntu Pro ecosystem (ESM)
	Priority string // Ubuntu's priority of the advisory, "" if none
	// Variants maps each kernel source package listed for the advisory
	// (linux, linux-aws, linux-hwe-6.8, …) to its state. A variant that is
	// not in the map has no data for the advisory: unknown, never "not
	// affected" (decided 2026-12-19).
	Variants map[string]UbuntuKernelFix
}

// UbuntuKernelFix is one kernel variant's state for an advisory.
type UbuntuKernelFix struct {
	FixedVersion string // "" while unfixed
	Priority     string // Canonical's priority for this variant when it differs, "" if not
}

// EOLRelease is one release cycle of a product on endoflife.date. Dates are
// YYYY-MM-DD, "" when unknown or not applicable.
type EOLRelease struct {
	Product     string // endoflife.date product, e.g. debian
	Release     string // release cycle, e.g. 12
	Codename    string // e.g. Bookworm, "" if none
	ReleaseDate string
	LTS         bool
	EOASFrom    string // end of active support (Debian: regular security support)
	EOLFrom     string // end of life (Debian: end of LTS)
	EOL         bool   // isEol when the data was generated
	EOESFrom    string // end of extended support (Debian: ELTS, Ubuntu: ESM)
	Maintained  bool   // isMaintained when the data was generated
	Latest      string // latest version of the cycle
}

// ErrFeedRejected wraps the reason a check refused an import.
var ErrFeedRejected = errors.New("import rejected")

// feedTables lists the tables holding each feed's generations. Only these
// names are ever put into SQL.
var feedTables = map[string][]string{
	"kev":                     {"feed_kev"},
	"debian-tracker":          {"feed_debian"},
	"endoflife":               {"feed_eol"},
	"epss":                    {"feed_epss"},
	"debian-security-support": {"feed_security_support"},
	"ubuntu-osv":              {"feed_ubuntu", "feed_ubuntu_kernel"},
}

func tablesOf(feed string) ([]string, error) {
	t, ok := feedTables[feed]
	if !ok {
		return nil, fmt.Errorf("unknown feed %q", feed)
	}
	return t, nil
}

const feedCols = `name, gen, last_attempt, last_success, last_change, last_error, last_error_at,
	etag, source_modified, sha256, encoding, size, records, dropped, releases, release_state, selected,
	data_version, data_date`

func scanFeedState(sc interface{ Scan(...any) error }) (FeedState, error) {
	var f FeedState
	var attempt, success, change, errAt, modified int64
	var releases, releaseState, selected string
	if err := sc.Scan(&f.Name, &f.Gen, &attempt, &success, &change, &f.LastError, &errAt,
		&f.ETag, &modified, &f.SHA256, &f.Encoding, &f.Size, &f.Records, &f.Dropped, &releases, &releaseState, &selected,
		&f.DataVersion, &f.DataDate); err != nil {
		return FeedState{}, err
	}
	f.LastAttempt, f.LastSuccess, f.LastChange = unixOrZero(attempt), unixOrZero(success), unixOrZero(change)
	f.LastErrorAt, f.SourceModified = unixOrZero(errAt), unixOrZero(modified)
	if err := json.Unmarshal([]byte(releases), &f.Releases); err != nil {
		return FeedState{}, fmt.Errorf("feed %s: releases: %w", f.Name, err)
	}
	if err := json.Unmarshal([]byte(releaseState), &f.ReleaseState); err != nil {
		return FeedState{}, fmt.Errorf("feed %s: release state: %w", f.Name, err)
	}
	if len(f.ReleaseState) == 0 {
		f.ReleaseState = nil
	}
	if err := json.Unmarshal([]byte(selected), &f.Selected); err != nil {
		return FeedState{}, fmt.Errorf("feed %s: selected releases: %w", f.Name, err)
	}
	if len(f.Selected) == 0 {
		f.Selected = nil
	}
	return f, nil
}

func unixOrZero(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

func zeroOrUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// FeedStates implements Store.
func (s *SQLite) FeedStates(ctx context.Context) (map[string]FeedState, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT "+feedCols+" FROM feed_state")
	if err != nil {
		return nil, fmt.Errorf("feed states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]FeedState{}
	for rows.Next() {
		f, err := scanFeedState(rows)
		if err != nil {
			return nil, fmt.Errorf("read feed state: %w", err)
		}
		out[f.Name] = f
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("feed states: %w", err)
	}
	return out, nil
}

func feedState(ctx context.Context, tx *sql.Tx, feed string) (FeedState, error) {
	f, err := scanFeedState(tx.QueryRowContext(ctx, "SELECT "+feedCols+" FROM feed_state WHERE name = ?", feed))
	if errors.Is(err, sql.ErrNoRows) {
		return FeedState{Name: feed}, nil
	}
	if err != nil {
		return FeedState{}, fmt.Errorf("feed %s: %w", feed, err)
	}
	return f, nil
}

func ensureFeedState(ctx context.Context, tx *sql.Tx, feed string) error {
	if _, err := tx.ExecContext(ctx, "INSERT INTO feed_state (name) VALUES (?) ON CONFLICT (name) DO NOTHING", feed); err != nil {
		return fmt.Errorf("feed %s: %w", feed, err)
	}
	return nil
}

// BeginFeedImport implements Store.
func (s *SQLite) BeginFeedImport(ctx context.Context, feed string) (int64, error) {
	if _, err := tablesOf(feed); err != nil {
		return 0, err
	}
	if _, err := s.PruneFeed(ctx, feed); err != nil {
		return 0, err
	}
	var gen int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := ensureFeedState(ctx, tx, feed); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, "SELECT gen FROM feed_state WHERE name = ?", feed).Scan(&gen)
	})
	if err != nil {
		return 0, err
	}
	return gen + 1, nil
}

// CommitFeedImport implements Store.
func (s *SQLite) CommitFeedImport(ctx context.Context, st FeedState, check func(prev FeedState) (*AuditEntry, error)) error {
	if _, err := tablesOf(st.Name); err != nil {
		return err
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		prev, err := feedState(ctx, tx, st.Name)
		if err != nil {
			return err
		}
		if st.Gen != prev.Gen+1 {
			return fmt.Errorf("feed %s: import of generation %d, but the current one is %d (another import ran)", st.Name, st.Gen, prev.Gen)
		}
		if check != nil {
			audit, err := check(prev)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrFeedRejected, err)
			}
			if audit != nil {
				if err := insertAudit(ctx, tx, *audit); err != nil {
					return err
				}
			}
		}
		releases, err := json.Marshal(nonNil(st.Releases))
		if err != nil {
			return fmt.Errorf("feed %s: releases: %w", st.Name, err)
		}
		releaseState := []byte("{}")
		if len(st.ReleaseState) > 0 {
			if releaseState, err = json.Marshal(st.ReleaseState); err != nil {
				return fmt.Errorf("feed %s: release state: %w", st.Name, err)
			}
		}
		selected, err := json.Marshal(nonNil(st.Selected))
		if err != nil {
			return fmt.Errorf("feed %s: selected releases: %w", st.Name, err)
		}
		if err := ensureFeedState(ctx, tx, st.Name); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE feed_state SET gen = ?, last_attempt = ?, last_success = ?, last_change = ?,
			last_error = '', last_error_at = 0, etag = ?, source_modified = ?, sha256 = ?, encoding = ?, size = ?,
			records = ?, dropped = ?, releases = ?, release_state = ?, selected = ?, data_version = ?, data_date = ? WHERE name = ?`,
			st.Gen, zeroOrUnix(st.LastAttempt), zeroOrUnix(st.LastSuccess), zeroOrUnix(st.LastChange),
			st.ETag, zeroOrUnix(st.SourceModified), st.SHA256, st.Encoding, st.Size,
			st.Records, st.Dropped, string(releases), string(releaseState), string(selected), st.DataVersion, st.DataDate, st.Name)
		if err != nil {
			return fmt.Errorf("feed %s: switch generation: %w", st.Name, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The previous generation is no longer read; removing it is cleanup
	// and may fail without harm (the next import retries).
	_, _ = s.PruneFeed(ctx, st.Name)
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// releaseTables are the feed tables with a release column, and their
// columns after gen, for CarryFeedReleases.
var releaseTables = map[string][]struct{ table, cols string }{
	"debian-tracker": {{"feed_debian", "release, source, advisory, status, fixed_version, urgency, nodsa, nodsa_reason, next_point_update, repo_version"}},
	"ubuntu-osv": {
		{"feed_ubuntu", "release, source, advisory, pro, fixed_version, priority"},
		{"feed_ubuntu_kernel", "release, advisory, pro, priority, variants"},
	},
}

// pruneKeys are the keys of feed tables without a rowid, for PruneFeed;
// other tables are pruned by rowid.
var pruneKeys = map[string]string{
	"feed_ubuntu": "gen, release, source, advisory, pro",
}

// CarryFeedReleases implements Store.
func (s *SQLite) CarryFeedReleases(ctx context.Context, feed string, from, to int64, releases []string) (map[string]int64, error) {
	tables, ok := releaseTables[feed]
	if !ok {
		return nil, fmt.Errorf("feed %s has no releases", feed)
	}
	out := map[string]int64{}
	for _, r := range releases {
		err := s.tx(ctx, func(tx *sql.Tx) error {
			for _, t := range tables {
				//nolint:gosec // G202: table and columns come from releaseTables, never from input
				res, err := tx.ExecContext(ctx, `INSERT INTO `+t.table+` (gen, `+t.cols+`) SELECT ?, `+t.cols+` FROM `+t.table+`
					WHERE gen = ? AND release = ?`, to, from, r)
				if err != nil {
					return fmt.Errorf("feed %s: keep release %s: %w", feed, r, err)
				}
				n, err := res.RowsAffected()
				if err != nil {
					return fmt.Errorf("feed %s: keep release %s: %w", feed, r, err)
				}
				out[r] += n
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ReleaseInUse implements Store.
func (s *SQLite) ReleaseInUse(ctx context.Context, osIDs []string, release string, byVersionID bool) (bool, error) {
	if len(osIDs) == 0 || release == "" {
		return false, nil
	}
	args := []any{release}
	for _, id := range osIDs {
		args = append(args, id)
	}
	col := "a.os_codename"
	if byVersionID {
		col = "a.os_version_id"
	}
	var used bool
	err := s.r.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM assets a JOIN hosts h ON h.id = a.host_id
		WHERE h.archived_at IS NULL AND `+col+` = ? AND a.os_id IN (?`+strings.Repeat(", ?", len(osIDs)-1)+`))`, args...).Scan(&used)
	if err != nil {
		return false, fmt.Errorf("hosts on %s: %w", release, err)
	}
	return used, nil
}

// RecordFeedAttempt implements Store.
func (s *SQLite) RecordFeedAttempt(ctx context.Context, feed string, at time.Time, fetchErr string) error {
	if _, err := tablesOf(feed); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := ensureFeedState(ctx, tx, feed); err != nil {
			return err
		}
		var err error
		if fetchErr == "" {
			_, err = tx.ExecContext(ctx, `UPDATE feed_state SET last_attempt = ?, last_success = ?, last_error = '', last_error_at = 0
				WHERE name = ?`, at.Unix(), at.Unix(), feed)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE feed_state SET last_attempt = ?, last_error = ?, last_error_at = ? WHERE name = ?`,
				at.Unix(), fetchErr, at.Unix(), feed)
		}
		if err != nil {
			return fmt.Errorf("feed %s: record attempt: %w", feed, err)
		}
		return nil
	})
}

// pruneBatch bounds how many rows one cleanup transaction removes, so that
// the single writer is not held for long.
const pruneBatch = 20000

// PruneFeed implements Store.
func (s *SQLite) PruneFeed(ctx context.Context, feed string) (int64, error) {
	tables, err := tablesOf(feed)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, t := range tables {
		key, ok := pruneKeys[t]
		if !ok {
			key = "rowid"
		}
		for {
			var n int64
			err := s.tx(ctx, func(tx *sql.Tx) error {
				//nolint:gosec // G202: t and key come from feedTables and pruneKeys, never from input
				res, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE (`+key+`) IN (SELECT `+key+` FROM `+t+`
					WHERE gen <> COALESCE((SELECT gen FROM feed_state WHERE name = ?), 0) LIMIT ?)`, feed, pruneBatch)
				if err != nil {
					return fmt.Errorf("delete: %w", err)
				}
				if n, err = res.RowsAffected(); err != nil {
					return fmt.Errorf("delete: %w", err)
				}
				return nil
			})
			if err != nil {
				return total, fmt.Errorf("feed %s: prune %s: %w", feed, t, err)
			}
			total += n
			if n < pruneBatch {
				break
			}
		}
	}
	return total, nil
}

// kevBatch bounds the rows of one insert transaction.
const kevBatch = 500

// InsertKEV implements Store.
func (s *SQLite) InsertKEV(ctx context.Context, gen int64, entries []KEVEntry) error {
	for len(entries) > 0 {
		n := min(len(entries), kevBatch)
		batch := entries[:n]
		entries = entries[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_kev (gen, cve, date_added, due_date, ransomware, vendor, product, name,
				short_description, required_action, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, e := range batch {
				if _, err := stmt.ExecContext(ctx, gen, e.CVE, e.DateAdded, e.DueDate, e.Ransomware, e.Vendor, e.Product, e.Name,
					e.ShortDescription, e.RequiredAction, e.Notes); err != nil {
					return fmt.Errorf("%s: %w", e.CVE, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store KEV entries: %w", err)
		}
	}
	return nil
}

// InsertSecuritySupport implements Store.
func (s *SQLite) InsertSecuritySupport(ctx context.Context, gen int64, entries []SecuritySupport) error {
	err := s.tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_security_support (gen, release, seq, pattern, status, last_version, ends, details)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("prepare: %w", err)
		}
		defer func() { _ = stmt.Close() }()
		for _, e := range entries {
			if _, err := stmt.ExecContext(ctx, gen, e.Release, e.Seq, e.Pattern, e.Status, e.LastVersion, e.Ends, e.Details); err != nil {
				return fmt.Errorf("%s %s: %w", e.Release, e.Pattern, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store security support entries: %w", err)
	}
	return nil
}

// SecuritySupport implements Store.
func (s *SQLite) SecuritySupport(ctx context.Context, release string) ([]SecuritySupport, error) {
	return securitySupport(ctx, s.r, release)
}

func securitySupport(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, release string) ([]SecuritySupport, error) {
	rows, err := q.QueryContext(ctx, `SELECT release, seq, pattern, status, last_version, ends, details FROM feed_security_support
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'debian-security-support') AND release = ? ORDER BY seq`, release)
	if err != nil {
		return nil, fmt.Errorf("read security support: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SecuritySupport
	for rows.Next() {
		var e SecuritySupport
		if err := rows.Scan(&e.Release, &e.Seq, &e.Pattern, &e.Status, &e.LastVersion, &e.Ends, &e.Details); err != nil {
			return nil, fmt.Errorf("read security support: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read security support: %w", err)
	}
	return out, nil
}

// InsertEPSS implements Store.
func (s *SQLite) InsertEPSS(ctx context.Context, gen int64, scores []EPSSScore) error {
	for len(scores) > 0 {
		n := min(len(scores), debianBatch)
		batch := scores[:n]
		scores = scores[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_epss (gen, cve, epss, percentile) VALUES (?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, e := range batch {
				if _, err := stmt.ExecContext(ctx, gen, e.CVE, e.EPSS, e.Percentile); err != nil {
					return fmt.Errorf("%s: %w", e.CVE, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store EPSS scores: %w", err)
		}
	}
	return nil
}

// EPSS implements Store.
func (s *SQLite) EPSS(ctx context.Context, cves []string) (map[string]EPSSScore, error) {
	out := map[string]EPSSScore{}
	for len(cves) > 0 {
		n := min(len(cves), 500)
		batch := cves[:n]
		cves = cves[n:]
		args := make([]any, 0, len(batch))
		for _, c := range batch {
			args = append(args, c)
		}
		//nolint:gosec // G202: only placeholders are concatenated
		rows, err := s.r.QueryContext(ctx, `SELECT cve, epss, percentile FROM feed_epss
			WHERE gen = (SELECT gen FROM feed_state WHERE name = 'epss') AND cve IN (?`+strings.Repeat(", ?", len(batch)-1)+`)`, args...)
		if err != nil {
			return nil, fmt.Errorf("read EPSS: %w", err)
		}
		for rows.Next() {
			var e EPSSScore
			if err := rows.Scan(&e.CVE, &e.EPSS, &e.Percentile); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("read EPSS: %w", err)
			}
			out[e.CVE] = e
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("read EPSS: %w", err)
		}
	}
	return out, nil
}

// KEV implements Store.
func (s *SQLite) KEV(ctx context.Context, cves []string) (map[string]KEVEntry, error) {
	out := map[string]KEVEntry{}
	for len(cves) > 0 {
		n := min(len(cves), 500)
		batch := cves[:n]
		cves = cves[n:]
		args := make([]any, 0, len(batch))
		for _, c := range batch {
			args = append(args, c)
		}
		//nolint:gosec // G202: only placeholders are concatenated
		rows, err := s.r.QueryContext(ctx, `SELECT cve, date_added, due_date, ransomware, vendor, product, name,
			short_description, required_action, notes FROM feed_kev
			WHERE gen = (SELECT gen FROM feed_state WHERE name = 'kev') AND cve IN (?`+strings.Repeat(", ?", len(batch)-1)+`)`, args...)
		if err != nil {
			return nil, fmt.Errorf("read KEV: %w", err)
		}
		for rows.Next() {
			var e KEVEntry
			if err := rows.Scan(&e.CVE, &e.DateAdded, &e.DueDate, &e.Ransomware, &e.Vendor, &e.Product, &e.Name,
				&e.ShortDescription, &e.RequiredAction, &e.Notes); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("read KEV: %w", err)
			}
			out[e.CVE] = e
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("read KEV: %w", err)
		}
	}
	return out, nil
}

// debianBatch rows are written per transaction.
const debianBatch = 1000

// InsertDebianAdvisories implements Store.
func (s *SQLite) InsertDebianAdvisories(ctx context.Context, gen int64, rows []DebianAdvisory) error {
	for len(rows) > 0 {
		n := min(len(rows), debianBatch)
		batch := rows[:n]
		rows = rows[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_debian (gen, release, source, advisory, status,
				fixed_version, urgency, nodsa, nodsa_reason, next_point_update, repo_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, a := range batch {
				if _, err := stmt.ExecContext(ctx, gen, a.Release, a.Source, a.Advisory, a.Status,
					a.FixedVersion, a.Urgency, a.NoDSA, a.NoDSAReason, a.NextPointUpdate, a.RepoVersion); err != nil {
					return fmt.Errorf("%s %s %s: %w", a.Release, a.Source, a.Advisory, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store Debian advisories: %w", err)
		}
	}
	return nil
}

// ubuntuBatch rows are written per transaction.
const ubuntuBatch = 5000

// InsertUbuntuAdvisories implements Store.
func (s *SQLite) InsertUbuntuAdvisories(ctx context.Context, gen int64, rows []UbuntuAdvisory) error {
	for len(rows) > 0 {
		n := min(len(rows), ubuntuBatch)
		batch := rows[:n]
		rows = rows[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_ubuntu (gen, release, source, advisory, pro,
				fixed_version, priority) VALUES (?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, a := range batch {
				if _, err := stmt.ExecContext(ctx, gen, a.Release, a.Source, a.Advisory, a.Pro, a.FixedVersion, a.Priority); err != nil {
					return fmt.Errorf("%s %s %s: %w", a.Release, a.Source, a.Advisory, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store Ubuntu advisories: %w", err)
		}
	}
	return nil
}

// InsertUbuntuKernelAdvisories implements Store.
func (s *SQLite) InsertUbuntuKernelAdvisories(ctx context.Context, gen int64, rows []UbuntuKernelAdvisory) error {
	for len(rows) > 0 {
		n := min(len(rows), ubuntuBatch)
		batch := rows[:n]
		rows = rows[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_ubuntu_kernel (gen, release, advisory, pro, priority, variants)
				VALUES (?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, a := range batch {
				v, err := EncodeKernelVariants(a.Variants)
				if err != nil {
					return fmt.Errorf("%s %s: %w", a.Release, a.Advisory, err)
				}
				if _, err := stmt.ExecContext(ctx, gen, a.Release, a.Advisory, a.Pro, a.Priority, v); err != nil {
					return fmt.Errorf("%s %s: %w", a.Release, a.Advisory, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store Ubuntu kernel advisories: %w", err)
		}
	}
	return nil
}

// EncodeKernelVariants returns the variants column of feed_ubuntu_kernel:
// a JSON object, keys sorted, each value [fixed version] or [fixed version,
// priority].
func EncodeKernelVariants(v map[string]UbuntuKernelFix) (string, error) {
	if len(v) == 0 {
		return "", errors.New("no kernel variants")
	}
	m := make(map[string][]string, len(v))
	for name, f := range v {
		if f.Priority != "" {
			m[name] = []string{f.FixedVersion, f.Priority}
		} else {
			m[name] = []string{f.FixedVersion}
		}
	}
	b, err := json.Marshal(m) // map keys are sorted
	if err != nil {
		return "", fmt.Errorf("encode kernel variants: %w", err)
	}
	return string(b), nil
}

// DecodeKernelVariants parses the variants column of feed_ubuntu_kernel.
func DecodeKernelVariants(s string) (map[string]UbuntuKernelFix, error) {
	var m map[string][]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, fmt.Errorf("decode kernel variants: %w", err)
	}
	out := make(map[string]UbuntuKernelFix, len(m))
	for name, v := range m {
		switch len(v) {
		case 1:
			out[name] = UbuntuKernelFix{FixedVersion: v[0]}
		case 2:
			out[name] = UbuntuKernelFix{FixedVersion: v[0], Priority: v[1]}
		default:
			return nil, fmt.Errorf("decode kernel variants: %s: %d values", name, len(v))
		}
	}
	return out, nil
}

// DebianAdvisories implements Store.
func (s *SQLite) DebianAdvisories(ctx context.Context, release string, sources []string) ([]DebianAdvisory, error) {
	return queryDebianAdvisories(ctx, s.r, release, sources)
}

// queryDebianAdvisories reads the current generation's rows. Inside a
// transaction the generation cannot change between the batches.
func queryDebianAdvisories(ctx context.Context, q querier, release string, sources []string) ([]DebianAdvisory, error) {
	var out []DebianAdvisory
	for len(sources) > 0 {
		n := min(len(sources), 500)
		batch := sources[:n]
		sources = sources[n:]
		args := make([]any, 0, len(batch)+1)
		args = append(args, release)
		for _, src := range batch {
			args = append(args, src)
		}
		rows, err := q.QueryContext(ctx, `SELECT release, source, advisory, status, fixed_version, urgency, nodsa,
				nodsa_reason, next_point_update, repo_version FROM feed_debian
			WHERE gen = (SELECT gen FROM feed_state WHERE name = 'debian-tracker') AND release = ?
				AND source IN (?`+strings.Repeat(", ?", len(batch)-1)+`)
			ORDER BY source, advisory`, args...)
		if err != nil {
			return nil, fmt.Errorf("read Debian advisories: %w", err)
		}
		for rows.Next() {
			var a DebianAdvisory
			if err := rows.Scan(&a.Release, &a.Source, &a.Advisory, &a.Status, &a.FixedVersion, &a.Urgency,
				&a.NoDSA, &a.NoDSAReason, &a.NextPointUpdate, &a.RepoVersion); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("read Debian advisories: %w", err)
			}
			out = append(out, a)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return nil, fmt.Errorf("read Debian advisories: %w", err)
		}
	}
	return out, nil
}

// queryUbuntuAdvisories reads the current generation's rows of the sources
// in one release (VERSION_ID), standard archive and Ubuntu Pro. Inside a
// transaction the generation cannot change between the batches.
func queryUbuntuAdvisories(ctx context.Context, q querier, release string, sources []string) ([]UbuntuAdvisory, error) {
	var out []UbuntuAdvisory
	for len(sources) > 0 {
		n := min(len(sources), 500)
		batch := sources[:n]
		sources = sources[n:]
		args := make([]any, 0, len(batch)+1)
		args = append(args, release)
		for _, src := range batch {
			args = append(args, src)
		}
		rows, err := q.QueryContext(ctx, `SELECT release, source, advisory, pro, fixed_version, priority FROM feed_ubuntu
			WHERE gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') AND release = ?
				AND source IN (?`+strings.Repeat(", ?", len(batch)-1)+`)
			ORDER BY source, advisory, pro`, args...)
		if err != nil {
			return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
		}
		rs, err := scanUbuntuAdvisories(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

// kernelVariantName bounds a kernel variant before it goes into a JSON path:
// the names of Ubuntu's kernel sources (linux, linux-hwe-6.8, linux-aws).
var kernelVariantName = regexp.MustCompile(`^linux(-[a-z0-9][a-z0-9.+]*)*$`)

// queryUbuntuKernelAdvisories reads the kernel rows of one variant in one
// release. SQLite's JSON functions pick the variant out of the variants
// column, so only the advisories listing it are returned.
func queryUbuntuKernelAdvisories(ctx context.Context, q querier, release, variant string) ([]UbuntuAdvisory, error) {
	if !kernelVariantName.MatchString(variant) {
		return nil, fmt.Errorf("read Ubuntu kernel advisories: invalid kernel variant %q", variant)
	}
	path := `$."` + variant + `"`
	rows, err := q.QueryContext(ctx, `SELECT advisory, pro, priority, json_extract(variants, ?) FROM feed_ubuntu_kernel
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') AND release = ?
			AND json_type(variants, ?) IS NOT NULL
		ORDER BY advisory, pro`, path, release, path)
	if err != nil {
		return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []UbuntuAdvisory
	for rows.Next() {
		a := UbuntuAdvisory{Release: release, Source: variant}
		var fix string
		if err := rows.Scan(&a.Advisory, &a.Pro, &a.Priority, &fix); err != nil {
			return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
		}
		f, err := DecodeKernelVariants(`{"v":` + fix + `}`)
		if err != nil {
			return nil, fmt.Errorf("read Ubuntu kernel advisories: %s %s: %w", release, a.Advisory, err)
		}
		a.FixedVersion = f["v"].FixedVersion
		if p := f["v"].Priority; p != "" {
			a.Priority = p
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
	}
	return out, nil
}

// scanUbuntuAdvisories reads and closes rows of feed_ubuntu.
func scanUbuntuAdvisories(rows *sql.Rows) ([]UbuntuAdvisory, error) {
	defer func() { _ = rows.Close() }()
	var out []UbuntuAdvisory
	for rows.Next() {
		var a UbuntuAdvisory
		if err := rows.Scan(&a.Release, &a.Source, &a.Advisory, &a.Pro, &a.FixedVersion, &a.Priority); err != nil {
			return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read Ubuntu advisories: %w", err)
	}
	return out, nil
}

// InsertEOLReleases implements Store.
func (s *SQLite) InsertEOLReleases(ctx context.Context, gen int64, rows []EOLRelease) error {
	for len(rows) > 0 {
		n := min(len(rows), kevBatch)
		batch := rows[:n]
		rows = rows[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO feed_eol (gen, product, release, codename, release_date, lts,
				eoas_from, eol_from, eol, eoes_from, maintained, latest) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return fmt.Errorf("prepare: %w", err)
			}
			defer func() { _ = stmt.Close() }()
			for _, r := range batch {
				if _, err := stmt.ExecContext(ctx, gen, r.Product, r.Release, r.Codename, r.ReleaseDate, r.LTS,
					r.EOASFrom, r.EOLFrom, r.EOL, r.EOESFrom, r.Maintained, r.Latest); err != nil {
					return fmt.Errorf("%s %s: %w", r.Product, r.Release, err)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("store endoflife.date releases: %w", err)
		}
	}
	return nil
}

// EOLReleases implements Store.
func (s *SQLite) EOLReleases(ctx context.Context, product string) ([]EOLRelease, error) {
	return queryEOLReleases(ctx, s.r, product)
}

func queryEOLReleases(ctx context.Context, q querier, product string) ([]EOLRelease, error) {
	rows, err := q.QueryContext(ctx, `SELECT product, release, codename, release_date, lts, eoas_from, eol_from, eol,
		eoes_from, maintained, latest FROM feed_eol
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'endoflife') AND product = ? ORDER BY rowid`, product)
	if err != nil {
		return nil, fmt.Errorf("endoflife.date releases: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []EOLRelease
	for rows.Next() {
		var r EOLRelease
		if err := rows.Scan(&r.Product, &r.Release, &r.Codename, &r.ReleaseDate, &r.LTS, &r.EOASFrom, &r.EOLFrom, &r.EOL,
			&r.EOESFrom, &r.Maintained, &r.Latest); err != nil {
			return nil, fmt.Errorf("endoflife.date releases: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("endoflife.date releases: %w", err)
	}
	return out, nil
}
