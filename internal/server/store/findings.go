package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Finding states (ARCHITECTURE §3, ADR 0010). The first three are open.
const (
	FindingAffected     = "affected"      // no fix in the distribution
	FindingFixPublished = "fix_published" // fixed version published, not installable from the host's sources
	FindingFixAvailable = "fix_available" // fixed version installable from the host's sources
	// FindingRemediated has one cause only: a successful scan shows the
	// fixed version (or newer) installed.
	FindingRemediated = "remediated"
	// FindingAdvisoryRemoved: an accepted feed import no longer lists the
	// advisory as affecting the package in this release. Never counted as
	// fixed.
	FindingAdvisoryRemoved = "advisory_removed"
	// FindingPackageRemoved: a successful scan shows none of the source
	// package's binary packages installed any more. Never counted as fixed.
	FindingPackageRemoved = "package_removed"
)

// FindingOpen reports whether a finding in state is open.
func FindingOpen(state string) bool {
	return state == FindingAffected || state == FindingFixPublished || state == FindingFixAvailable
}

// FindingBinary is an installed binary package built from the finding's
// source package.
type FindingBinary struct {
	Name          string `json:"name"`
	Arch          string `json:"arch"`
	Version       string `json:"version"`
	SourceVersion string `json:"source_version"`
	// Candidate is the version apt would upgrade to, "" if none is known.
	Candidate string `json:"candidate,omitempty"`
}

// Usage states.
const (
	UsageYes     = "yes"
	UsageNo      = "no"
	UsageUnknown = "unknown"
	// UsageRunningKernel is the user of a kernel finding's packages.
	UsageRunningKernel = "running kernel"
)

// Usage says whether a finding's packages are used on the host: loaded by
// a running process outside containers (procmaps), and holding programs
// that start with raised privileges (collector privileged). "Not in use"
// may lower a priority only when both are known to be "no" (ADR 0010).
type Usage struct {
	InUse string   `json:"in_use,omitempty"`
	By    []string `json:"by,omitempty"` // units, process names or "other processes" using them
	// Privileged: setuid/setgid or file capabilities; Files names them.
	Privileged string   `json:"privileged,omitempty"`
	Files      []string `json:"files,omitempty"`
	// Unknown says why InUse or Privileged is unknown.
	Unknown []string `json:"unknown,omitempty"`
}

// Finding is a vulnerability finding of an asset: one advisory against one
// source package.
type Finding struct {
	ID        int64
	HostID    string
	Scope     int64  // 0: the host
	Ecosystem string // e.g. Debian:bookworm
	Source    string
	Advisory  string
	State     string
	// Reasons say why a finding is fix_published, or why it was closed.
	Reasons []string
	// Unconfirmed is why Provenum cannot decide reliably; "" if it can
	// (ADR 0010). Unconfirmed findings create no actions.
	Unconfirmed  string
	Installed    string // lowest affected installed source version
	FixedVersion string // "" when the distribution has no fix
	Binaries     []FindingBinary
	// Restart lists what still runs the old code although the fix is
	// installed (fix_available): systemd units, or "comm (pid N)" for
	// processes outside a unit. A service-restart, not an upgrade, fixes it.
	Restart []string
	// Reboot: the fixed kernel is installed but not running (fix_available).
	Reboot bool
	// Usage is set while the finding is open.
	Usage         Usage
	TrackerStatus string
	Urgency       string
	NoDSA         string
	NoDSAReason   string
	OpenedAt      time.Time
	UpdatedAt     time.Time
	ClosedAt      time.Time // zero: open
}

// Key identifies a finding within its asset.
func (f Finding) Key() string {
	return fmt.Sprintf("%d\x00%s\x00%s\x00%s", f.Scope, f.Ecosystem, f.Source, f.Advisory)
}

// FindingEvent is one state change of a finding; From is "" when it opened.
type FindingEvent struct {
	FindingID int64
	At        time.Time
	From      string
	To        string
	Reasons   []string
}

// Match states of an asset.
const (
	MatchMatched        = "matched"          // matched against advisory data (see Gaps for what was not)
	MatchNoAdvisoryData = "no_advisory_data" // no advisory data for the asset's OS release
	MatchNoInventory    = "no_inventory"     // no successful package inventory yet
)

// MatchState is what an asset's latest match was based on.
type MatchState struct {
	HostID     string
	ComputedAt time.Time
	Status     string
	Ecosystem  string
	FeedGen    int64
	Gaps       []Gap
	OSSupport  OSSupport
	Pending    HostPending
	// UsageUnknown says why the use of the host's packages is unknown, ""
	// when package_users holds it (the where search).
	UsageUnknown string
	// Kernel is the running kernel the kernel advisories were matched
	// against (the where search).
	Kernel KernelRun
}

// KernelRun is the running kernel of a host's latest match. Source is ""
// when its advisories were not matched; Unknown then says why ("" for a
// host matched before it was recorded).
type KernelRun struct {
	Source string `json:"source,omitempty"` // advisory source: linux, linux-6.12
	// Version is the build of the running kernel when Exact, otherwise the
	// version of its image package, which an in-place upgrade may have
	// raised above the running build.
	Version string `json:"version,omitempty"`
	Exact   bool   `json:"exact,omitempty"`
	Image   string `json:"image,omitempty"` // the running image package, or the newest installed one
	// Unconfirmed: the running kernel is not from a package and the newest
	// installed image stands in for it.
	Unconfirmed string `json:"unconfirmed,omitempty"`
	Unknown     string `json:"unknown,omitempty"`
	// Livepatches names the live patches enabled in the running kernel; they
	// close no finding (ADR 0010).
	Livepatches []string `json:"livepatches,omitempty"`
}

// Gap is something Provenum does not know about a host (CLAUDE.md,
// principle 8). Short says it in plain words for the summary (level 0):
// "Usage data incomplete, collector needs root". Detail has the
// technical cause for the host detail: "collector procmaps failed: could
// not read 3 of 5 processes (permission denied)".
type Gap struct {
	Short  string `json:"short"`
	Detail string `json:"detail"`
	// Note: a quiet note, not a gap. It leaves the host's state as it is,
	// is not among the summary's coverage gaps, and is shown on the host
	// only (e.g. kernel CVEs without data for the running variant, none of
	// which would be an alert).
	Note bool `json:"note,omitempty"`
}

// UnmarshalJSON also reads a gap stored as a plain string, before gaps
// had a short form: both fields get the string.
func (g *Gap) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("gap: %w", err)
		}
		g.Short, g.Detail = s, s
		return nil
	}
	type plain Gap
	if err := json.Unmarshal(b, (*plain)(g)); err != nil {
		return fmt.Errorf("gap: %w", err)
	}
	return nil
}

// HostPending is what a host needs apart from its findings.
type HostPending struct {
	// Restarts are all units and processes (outside containers) that still
	// map replaced package files, with the packages (name:arch).
	Restarts []PendingRestart `json:"restarts,omitempty"`
	// RestartUnknown says why Restarts is not known.
	RestartUnknown string `json:"restart_unknown,omitempty"`
	// Reboot says why a reboot is pending ("" if none is known): a newer
	// kernel installed, or /run/reboot-required.
	Reboot string `json:"reboot,omitempty"`
	// AptSources are host-wide causes that keep published fixes from
	// being installable: stale apt lists, no security repository.
	AptSources []AptIssue `json:"apt_sources,omitempty"`
	// SecuritySupport: installed source packages whose security support
	// Debian limits or ends before the release's (debian-security-support).
	SecuritySupport []SupportLimit `json:"security_support,omitempty"`
	// Updates: what apt upgrade would install (ADR 0015, routine
	// updates); nil when not computed (no package inventory yet, or not a
	// Debian host).
	Updates *HostUpdates `json:"updates,omitempty"`
}

// HostUpdates sums up a host's pending updates: every installed package
// whose apt candidate is newer, whatever its findings (ADR 0015).
type HostUpdates struct {
	// Packages counts them; the list is computed on request from the
	// latest snapshot (level 2), so that match states stay small.
	Packages int `json:"packages"`
	// Unknown says why the candidates are unknown (aptsources failed):
	// such a host is never "up to date" (principle 8).
	Unknown string `json:"unknown,omitempty"`
	// Incomplete says which lists apt upgrades from could not be read: a
	// newer version may be in them.
	Incomplete string `json:"incomplete,omitempty"`
	// ListsOutdated says why apt's lists may not offer every update: they
	// are older than apt_lists_max_age or missing ("apt lists 199 days
	// old", the cause of the refresh-package-lists action). With no pending
	// updates the host is then unknown, never up to date (principle 8);
	// with some, more may be pending.
	ListsOutdated string `json:"lists_outdated,omitempty"`
	// Restart: what uses packages that upgrade (units, process names,
	// "other processes"), sorted; RestartUnknown says why use is not known.
	Restart        []string `json:"restart,omitempty"`
	RestartUnknown string   `json:"restart_unknown,omitempty"`
	// Reboot: a kernel image upgrades.
	Reboot bool `json:"reboot,omitempty"`
	// Phased counts the packages whose candidate is a phased update
	// (Ubuntu): apt list --upgradable lists them, apt upgrade may hold
	// them back. Counted in Packages too.
	Phased int `json:"phased,omitempty"`
}

// PendingUpdate is one installed binary package with a newer apt
// candidate.
type PendingUpdate struct {
	Name      string `json:"name"`
	Arch      string `json:"arch"`
	Installed string `json:"installed"`
	Candidate string `json:"candidate"`
	Source    string `json:"source"`
	// Phased is the candidate's Phased-Update-Percentage (0 to 99) when it
	// is a phased update, which apt upgrade may hold back on this host;
	// nil: not phased.
	Phased *int `json:"phased,omitempty"`
}

// Security support of an installed source package (SupportLimit.Status).
const (
	SupportLimitEnded   = "ended"   // no further security fixes
	SupportLimitEnding  = "ending"  // ends on Ends, in the future
	SupportLimitLimited = "limited" // no regular security support, e.g. trusted content only
)

// SupportLimit is one installed source package with limited or ended
// security support, as debian-security-support lists it.
type SupportLimit struct {
	Source string `json:"source"`
	Status string `json:"status"`
	// Ends: ended or ending, YYYY-MM-DD; "" when the list does not say.
	Ends        string `json:"ends,omitempty"`
	LastVersion string `json:"last_version,omitempty"`
	Details     string `json:"details,omitempty"`
}

// AptIssue is one cause in the host's package sources (ADR 0010).
type AptIssue struct {
	Variant string `json:"variant"`         // AptRefresh, AptAddSecurity, AptEnableESM
	Reason  string `json:"reason"`          // as in the findings' reasons, e.g. "apt lists 3 days old"
	Suite   string `json:"suite,omitempty"` // add-security: the missing suite, e.g. bookworm-security
	Short   string `json:"short,omitempty"` // refresh: the cause for a title, e.g. "apt lists 3 days old"
}

// PendingRestart is one unit ("nginx.service") or process ("bash (pid
// 900)") still using replaced files.
type PendingRestart struct {
	Target   string   `json:"target"`
	Packages []string `json:"packages"`
	// Unknown are those of Packages whose version the target loaded is not
	// known, with why: the restart's security relevance is unknown (the
	// restart gap, ADR 0010).
	Unknown []UnknownLoaded `json:"unknown,omitempty"`
}

// UnknownLoaded is a package whose version a process loaded is not known.
type UnknownLoaded struct {
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

// Support states of a host's OS release (ARCHITECTURE §5.3, ADR 0009).
const (
	SupportSupported = "supported"
	SupportEnding    = "ending" // within 90 days
	SupportEnded     = "ended"  // the basis of os-migration
	// SupportExtended: the release's support ended, but the host has the
	// sources of a paid extended support (Debian ELTS) configured, which
	// still runs: no os-migration, and no advisory data.
	SupportExtended = "extended"
	SupportUnknown  = "unknown" // no os-migration; Reason says why
)

// OSSupport is the support status of a host's OS release.
type OSSupport struct {
	Status  string `json:"status,omitempty"`
	Product string `json:"product,omitempty"` // endoflife.date product, e.g. debian
	Cycle   string `json:"cycle,omitempty"`   // e.g. 12
	Ends    string `json:"ends,omitempty"`    // YYYY-MM-DD: the support end that applies, "" if unknown
	Reason  string `json:"reason,omitempty"`  // plain English, with the source of the data
}

// MatchView reads an asset's inventory, findings and the current advisory
// data inside one match transaction: the data cannot change while it is
// read, and no feed generation is pruned under it.
type MatchView interface {
	Inventory
	// Findings returns the asset's findings in a scope, open and closed.
	Findings(scope int64) ([]Finding, error)
	// OpenScopes returns the scopes with open findings (0: the host, else a
	// container's workload, which may be gone).
	OpenScopes() ([]int64, error)
	// MatchState returns the asset's latest match state (ErrNotFound if
	// it was never matched).
	MatchState() (MatchState, error)
	FeedState(feed string) (FeedState, error)
	// DebianAdvisories returns the current tracker rows of the sources in
	// one release.
	DebianAdvisories(release string, sources []string) ([]DebianAdvisory, error)
	// UbuntuAdvisories returns the current ubuntu-osv rows of the sources
	// in one release (VERSION_ID), standard archive and Ubuntu Pro.
	UbuntuAdvisories(release string, sources []string) ([]UbuntuAdvisory, error)
	// UbuntuKernelAdvisories returns the current ubuntu-osv kernel rows of
	// one kernel variant (linux, linux-aws, linux-hwe-6.8) in one release,
	// as rows of that source: the variant's fixed version, and its priority
	// where Canonical gives one, else the advisory's. Advisories that do not
	// list the variant are left out: no data, never "not affected".
	UbuntuKernelAdvisories(release, variant string) ([]UbuntuAdvisory, error)
	// UbuntuKernelListed reports whether the current ubuntu-osv kernel rows
	// of a release list an advisory for any variant.
	UbuntuKernelListed(release, advisory string) (bool, error)
	// UbuntuKernelFacts returns, for the current ubuntu-osv kernel rows of a
	// release, the advisories they list (any variant), and those of them in
	// the current CISA KEV catalogue or with a current EPSS score at or
	// above epssMin (0: none by EPSS), both sorted.
	UbuntuKernelFacts(release string, epssMin float64) (advisories, alerting []string, err error)
	// EOLReleases returns the current endoflife.date cycles of a product.
	EOLReleases(product string) ([]EOLRelease, error)
	// SecuritySupport returns the current debian-security-support entries
	// of a Debian release ("12"), in list order.
	SecuritySupport(release string) ([]SecuritySupport, error)
}

// FindingChanges are what a match writes.
type FindingChanges struct {
	State MatchState
	// Findings are inserted (ID 0) or updated (by ID). A new finding and
	// every state change is recorded as an event at UpdatedAt.
	Findings []Finding
	// Users replaces the host's package users when not nil; State's
	// UsageUnknown is written with them.
	Users *PackageUsers
	// Origins replaces the host's package origins, of every scope, when
	// not nil.
	Origins *[]PackageOrigin
}

// PackageOrigin is an installed package that is not from the
// distribution (ADR 0015, section 2): it is not matched with its data.
type PackageOrigin struct {
	Scope  int64  // 0: the host, else the container's workload
	Name   string // binary package
	Arch   string
	Kind   string // OriginOther or OriginBackports
	Origin string // the repository, e.g. "nginx", "apt.postgresql.org"
	Basis  string // how it was told, e.g. "version marker ~bookworm"
}

// Kinds of package origin.
const (
	OriginOther     = "other"     // another repository: not from the distribution
	OriginBackports = "backports" // the distribution's backports: no security support
)

// PackageUsers is what uses a host's packages outside containers: binary
// package name -> its users, from procmaps.
type PackageUsers map[string][]PackageUser

// PackageUser kinds.
const (
	UserUnit    = "unit"
	UserProcess = "process"
	UserOther   = "other" // "other processes"
)

// PackageUser is a unit or process that maps a package's files.
type PackageUser struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type txMatch struct {
	txInventory
}

func (t txMatch) Findings(scope int64) ([]Finding, error) {
	return queryFindings(t.ctx, t.tx, "WHERE asset_id = ? AND scope = ?", t.hostID, scope)
}

func (t txMatch) OpenScopes() ([]int64, error) {
	rows, err := t.tx.QueryContext(t.ctx, "SELECT DISTINCT scope FROM findings WHERE asset_id = ? AND closed_at IS NULL ORDER BY scope", t.hostID)
	if err != nil {
		return nil, fmt.Errorf("open scopes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []int64
	for rows.Next() {
		var sc int64
		if err := rows.Scan(&sc); err != nil {
			return nil, fmt.Errorf("open scopes: %w", err)
		}
		out = append(out, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("open scopes: %w", err)
	}
	return out, nil
}

func (t txMatch) MatchState() (MatchState, error) {
	states, err := queryMatchStates(t.ctx, t.tx, "WHERE asset_id = ?", t.hostID)
	if err != nil {
		return MatchState{}, err
	}
	if len(states) == 0 {
		return MatchState{}, ErrNotFound
	}
	return states[0], nil
}

func (t txMatch) FeedState(feed string) (FeedState, error) { return feedState(t.ctx, t.tx, feed) }

func (t txMatch) SecuritySupport(release string) ([]SecuritySupport, error) {
	return securitySupport(t.ctx, t.tx, release)
}

func (t txMatch) EOLReleases(product string) ([]EOLRelease, error) {
	return queryEOLReleases(t.ctx, t.tx, product)
}

func (t txMatch) DebianAdvisories(release string, sources []string) ([]DebianAdvisory, error) {
	return queryDebianAdvisories(t.ctx, t.tx, release, sources)
}

func (t txMatch) UbuntuAdvisories(release string, sources []string) ([]UbuntuAdvisory, error) {
	return queryUbuntuAdvisories(t.ctx, t.tx, release, sources)
}

func (t txMatch) UbuntuKernelAdvisories(release, variant string) ([]UbuntuAdvisory, error) {
	return queryUbuntuKernelAdvisories(t.ctx, t.tx, release, variant)
}

func (t txMatch) UbuntuKernelFacts(release string, epssMin float64) ([]string, []string, error) {
	all, err := t.strings("Ubuntu kernel advisories", `SELECT DISTINCT advisory FROM feed_ubuntu_kernel
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') AND release = ? ORDER BY advisory`, release)
	if err != nil {
		return nil, nil, err
	}
	if epssMin <= 0 || epssMin > 1 {
		epssMin = 2 // no score reaches it
	}
	alerting, err := t.strings("Ubuntu kernel advisories in KEV or above the EPSS threshold", `SELECT DISTINCT advisory FROM feed_ubuntu_kernel
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') AND release = ?
			AND (advisory IN (SELECT cve FROM feed_kev WHERE gen = (SELECT gen FROM feed_state WHERE name = 'kev'))
				OR advisory IN (SELECT cve FROM feed_epss WHERE gen = (SELECT gen FROM feed_state WHERE name = 'epss') AND epss >= ?))
		ORDER BY advisory`, release, epssMin)
	return all, alerting, err
}

// strings runs a query of one text column; what names it in errors.
func (t txMatch) strings(what, query string, args ...any) ([]string, error) {
	rows, err := t.tx.QueryContext(t.ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("read %s: %w", what, err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	return out, nil
}

func (t txMatch) UbuntuKernelListed(release, advisory string) (bool, error) {
	var n int
	err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FROM feed_ubuntu_kernel
		WHERE gen = (SELECT gen FROM feed_state WHERE name = 'ubuntu-osv') AND release = ? AND advisory = ?`, release, advisory).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("read Ubuntu kernel advisories: %w", err)
	}
	return n > 0, nil
}

// MatchHost implements Store.
func (s *SQLite) MatchHost(ctx context.Context, hostID string, fn func(MatchView) (*FindingChanges, error)) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		ch, err := fn(txMatch{txInventory{ctx: ctx, tx: tx, hostID: hostID}})
		if err != nil || ch == nil {
			return err
		}
		for _, f := range ch.Findings {
			if err := writeFinding(ctx, tx, hostID, f); err != nil {
				return err
			}
		}
		st := ch.State
		gaps, err := jsonArray(st.Gaps)
		if err != nil {
			return err
		}
		support, err := json.Marshal(st.OSSupport)
		if err != nil {
			return fmt.Errorf("match state: %w", err)
		}
		pending, err := json.Marshal(st.Pending)
		if err != nil {
			return fmt.Errorf("match state: %w", err)
		}
		kernel, err := json.Marshal(st.Kernel)
		if err != nil {
			return fmt.Errorf("match state: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO match_state (asset_id, computed_at, status, ecosystem, feed_gen, gaps, os_support, pending,
			usage_unknown, kernel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (asset_id) DO UPDATE SET computed_at = excluded.computed_at,
			status = excluded.status, ecosystem = excluded.ecosystem, feed_gen = excluded.feed_gen, gaps = excluded.gaps,
			os_support = excluded.os_support, pending = excluded.pending, usage_unknown = excluded.usage_unknown, kernel = excluded.kernel`,
			hostID, st.ComputedAt.Unix(), st.Status, st.Ecosystem, st.FeedGen, gaps, string(support), string(pending), st.UsageUnknown, string(kernel))
		if err != nil {
			return fmt.Errorf("match state: %w", err)
		}
		if ch.Users != nil {
			if err := writePackageUsers(ctx, tx, hostID, *ch.Users); err != nil {
				return err
			}
		}
		if ch.Origins != nil {
			return writePackageOrigins(ctx, tx, hostID, *ch.Origins)
		}
		return nil
	})
}

func writePackageOrigins(ctx context.Context, tx *sql.Tx, hostID string, list []PackageOrigin) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM package_origins WHERE asset_id = ?", hostID); err != nil {
		return fmt.Errorf("package origins: %w", err)
	}
	if len(list) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO package_origins (asset_id, scope, name, arch, kind, origin, basis)
		VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("package origins: %w", err)
	}
	defer func() { _ = stmt.Close() }()
	for _, o := range list {
		if _, err := stmt.ExecContext(ctx, hostID, o.Scope, o.Name, o.Arch, o.Kind, o.Origin, o.Basis); err != nil {
			return fmt.Errorf("package origins: %w", err)
		}
	}
	return nil
}

func writeFinding(ctx context.Context, tx *sql.Tx, hostID string, f Finding) error {
	reasons, err := jsonArray(f.Reasons)
	if err != nil {
		return err
	}
	binaries, err := jsonArray(f.Binaries)
	if err != nil {
		return err
	}
	restart, err := jsonArray(f.Restart)
	if err != nil {
		return err
	}
	usage, err := json.Marshal(f.Usage)
	if err != nil {
		return fmt.Errorf("encode usage: %w", err)
	}
	var closed any
	if !f.ClosedAt.IsZero() {
		closed = f.ClosedAt.Unix()
	}
	from := ""
	id := f.ID
	if id == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO findings (asset_id, scope, ecosystem, source, advisory, state, reasons,
			unconfirmed, installed, fixed_version, binaries, restart, reboot, usage, tracker_status, urgency, nodsa, nodsa_reason, opened_at,
			updated_at, closed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			hostID, f.Scope, f.Ecosystem, f.Source, f.Advisory, f.State, reasons, f.Unconfirmed, f.Installed,
			f.FixedVersion, binaries, restart, f.Reboot, string(usage), f.TrackerStatus, f.Urgency, f.NoDSA, f.NoDSAReason, f.OpenedAt.Unix(),
			f.UpdatedAt.Unix(), closed).Scan(&id)
		if err != nil {
			return fmt.Errorf("insert finding %s %s: %w", f.Source, f.Advisory, err)
		}
	} else {
		err = tx.QueryRowContext(ctx, "SELECT state FROM findings WHERE id = ? AND asset_id = ?", f.ID, hostID).Scan(&from)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("finding %d of host %s: %w", f.ID, hostID, ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("read finding %d: %w", f.ID, err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET state = ?, reasons = ?, unconfirmed = ?, installed = ?,
			fixed_version = ?, binaries = ?, restart = ?, reboot = ?, usage = ?, tracker_status = ?, urgency = ?, nodsa = ?, nodsa_reason = ?,
			opened_at = ?, updated_at = ?, closed_at = ? WHERE id = ?`,
			f.State, reasons, f.Unconfirmed, f.Installed, f.FixedVersion, binaries, restart, f.Reboot, string(usage), f.TrackerStatus, f.Urgency, f.NoDSA,
			f.NoDSAReason, f.OpenedAt.Unix(), f.UpdatedAt.Unix(), closed, f.ID)
		if err != nil {
			return fmt.Errorf("update finding %d: %w", f.ID, err)
		}
		if from == f.State {
			return nil
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO finding_events (finding_id, at, from_state, to_state, reasons) VALUES (?, ?, ?, ?, ?)",
		id, f.UpdatedAt.Unix(), from, f.State, reasons)
	if err != nil {
		return fmt.Errorf("finding event: %w", err)
	}
	return nil
}

// jsonArray encodes a slice as a JSON array; nil becomes [].
func jsonArray[T any](v []T) (string, error) {
	if v == nil {
		v = []T{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("encode: %w", err)
	}
	return string(b), nil
}

const findingCols = `id, asset_id, scope, ecosystem, source, advisory, state, reasons, unconfirmed, installed, fixed_version,
	binaries, restart, reboot, usage, tracker_status, urgency, nodsa, nodsa_reason, opened_at, updated_at, closed_at`

func queryFindings(ctx context.Context, q querier, where string, args ...any) ([]Finding, error) {
	var out []Finding
	err := eachFinding(ctx, q, "SELECT "+findingCols+" FROM findings "+where+" ORDER BY scope, ecosystem, source, advisory", args, func(f Finding) error {
		out = append(out, f)
		return nil
	})
	return out, err
}

// eachFinding calls fn with every finding the query selects, one row at a
// time: a caller that keeps only what it needs holds no more in memory.
func eachFinding(ctx context.Context, q querier, query string, args []any, fn func(Finding) error) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var f Finding
		var reasons, binaries, restart, usage string
		var opened, updated int64
		var closed sql.NullInt64
		if err := rows.Scan(&f.ID, &f.HostID, &f.Scope, &f.Ecosystem, &f.Source, &f.Advisory, &f.State, &reasons,
			&f.Unconfirmed, &f.Installed, &f.FixedVersion, &binaries, &restart, &f.Reboot, &usage, &f.TrackerStatus, &f.Urgency, &f.NoDSA,
			&f.NoDSAReason, &opened, &updated, &closed); err != nil {
			return fmt.Errorf("findings: %w", err)
		}
		if err := json.Unmarshal([]byte(reasons), &f.Reasons); err != nil {
			return fmt.Errorf("finding %d reasons: %w", f.ID, err)
		}
		if err := json.Unmarshal([]byte(binaries), &f.Binaries); err != nil {
			return fmt.Errorf("finding %d binaries: %w", f.ID, err)
		}
		if err := json.Unmarshal([]byte(restart), &f.Restart); err != nil {
			return fmt.Errorf("finding %d restart: %w", f.ID, err)
		}
		if len(f.Restart) == 0 {
			f.Restart = nil
		}
		if err := json.Unmarshal([]byte(usage), &f.Usage); err != nil {
			return fmt.Errorf("finding %d usage: %w", f.ID, err)
		}
		f.OpenedAt, f.UpdatedAt = time.Unix(opened, 0).UTC(), time.Unix(updated, 0).UTC()
		if closed.Valid {
			f.ClosedAt = time.Unix(closed.Int64, 0).UTC()
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("findings: %w", err)
	}
	return nil
}

// Group is one source package of an ecosystem: what a package-upgrade
// action and a line of "No fix yet" are about.
type Group struct {
	Ecosystem string `json:"e"`
	Source    string `json:"s"`
}

// FindingQuery selects open findings of active hosts.
type FindingQuery struct {
	// Groups: only findings of these groups; nil: all.
	Groups []Group
	// HostIDs: only findings of these hosts; nil: all.
	HostIDs []string
	// HostLevel: only what the actions of a host read (service-restart,
	// host-reboot, apt-sources): findings waiting for a restart or a
	// reboot, and fix_published ones.
	HostLevel bool
	// ByHost orders by host, then group; by default by group, then host.
	ByHost bool
}

// hostLevelCond selects what FindingQuery.HostLevel reads; the same text
// as the condition of the partial index findings_open_host (0021).
const hostLevelCond = "(restart <> '[]' OR reboot = 1 OR state = 'fix_published')"

// where builds the condition of q without its groups. +asset_id keeps the
// filter on active hosts from choosing the index: the group and host
// indexes return the rows in the order the callers read them.
func (q FindingQuery) where() (string, []any, error) {
	where := "WHERE closed_at IS NULL AND +asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)"
	var args []any
	if q.HostIDs != nil {
		b, err := json.Marshal(q.HostIDs)
		if err != nil {
			return "", nil, fmt.Errorf("findings: %w", err)
		}
		where += " AND asset_id IN (SELECT value FROM json_each(?))"
		args = append(args, string(b))
	}
	if q.HostLevel {
		where += " AND " + hostLevelCond
	}
	return where, args, nil
}

// statement is a query with its arguments.
type statement struct {
	sql  string
	args []any
}

// statements returns the queries EachOpenFinding runs for q, in order.
// Selected groups are read one query each, from the group index in order:
// a query for all of them at once would sort their rows first.
func (q FindingQuery) statements() ([]statement, error) {
	where, args, err := q.where()
	if err != nil {
		return nil, err
	}
	sel := "SELECT " + findingCols + " FROM findings "
	switch {
	case q.ByHost && q.Groups == nil:
		return []statement{{sel + where + " ORDER BY asset_id, ecosystem, source, advisory", args}}, nil
	case q.ByHost:
		return nil, errors.New("findings: ByHost with groups is not supported")
	case q.Groups == nil:
		return []statement{{sel + where + " ORDER BY ecosystem, source, asset_id, advisory", args}}, nil
	}
	out := make([]statement, 0, len(q.Groups))
	for _, g := range q.Groups {
		out = append(out, statement{sel + where + " AND ecosystem = ? AND source = ? ORDER BY asset_id, advisory",
			append(slices.Clone(args), g.Ecosystem, g.Source)})
	}
	return out, nil
}

// advisoriesStatement returns the query of OpenAdvisories for q.
func (q FindingQuery) advisoriesStatement() (statement, error) {
	where, args, err := q.where()
	if err != nil {
		return statement{}, err
	}
	from := "findings"
	switch {
	case q.Groups != nil:
		b, err := json.Marshal(q.Groups)
		if err != nil {
			return statement{}, fmt.Errorf("open advisories: %w", err)
		}
		where += " AND (ecosystem, source) IN (SELECT value ->> '$.e', value ->> '$.s' FROM json_each(?))"
		args = append(args, string(b))
	case q.HostIDs == nil && !q.HostLevel:
		from = "findings INDEXED BY findings_open_group" // covers the query
	}
	return statement{"SELECT DISTINCT advisory FROM " + from + " " + where + " ORDER BY advisory", args}, nil
}

// EachOpenFinding implements Store.
func (s *SQLite) EachOpenFinding(ctx context.Context, q FindingQuery, fn func(Finding) error) error {
	stmts, err := q.statements()
	if err != nil {
		return err
	}
	for _, st := range stmts {
		if err := eachFinding(ctx, s.r, st.sql, st.args, fn); err != nil {
			return err
		}
	}
	return nil
}

// OpenAdvisories implements Store.
func (s *SQLite) OpenAdvisories(ctx context.Context, q FindingQuery) ([]string, error) {
	st, err := q.advisoriesStatement()
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, st.sql, st.args...)
	if err != nil {
		return nil, fmt.Errorf("open advisories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, fmt.Errorf("open advisories: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("open advisories: %w", err)
	}
	return out, nil
}

// PutOverview implements Store.
func (s *SQLite) PutOverview(ctx context.Context, summary, data []byte, at time.Time) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO overview (id, computed_at, summary, data) VALUES (1, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET computed_at = excluded.computed_at, summary = excluded.summary, data = excluded.data`,
		at.Unix(), string(summary), string(data))
	if err != nil {
		return fmt.Errorf("store overview: %w", err)
	}
	return nil
}

// Overview implements Store.
func (s *SQLite) Overview(ctx context.Context, full bool) ([]byte, time.Time, error) {
	col := "summary"
	if full {
		col = "data"
	}
	var at int64
	var data string
	err := s.r.QueryRowContext(ctx, "SELECT computed_at, "+col+" FROM overview WHERE id = 1").Scan(&at, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, ErrNotFound
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("overview: %w", err)
	}
	return []byte(data), time.Unix(at, 0).UTC(), nil
}

// FindingsByHost implements Store.
func (s *SQLite) FindingsByHost(ctx context.Context, hostID string) ([]Finding, error) {
	return queryFindings(ctx, s.r, "WHERE asset_id = ?", hostID)
}

// FindingsByIDs implements Store.
func (s *SQLite) FindingsByIDs(ctx context.Context, ids []int64) ([]Finding, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}
	return queryFindings(ctx, s.r, "WHERE id IN (SELECT value FROM json_each(?))", string(list))
}

// FindingEvents implements Store.
func (s *SQLite) FindingEvents(ctx context.Context, findingID int64) ([]FindingEvent, error) {
	rows, err := s.r.QueryContext(ctx, "SELECT finding_id, at, from_state, to_state, reasons FROM finding_events WHERE finding_id = ? ORDER BY at, id", findingID)
	if err != nil {
		return nil, fmt.Errorf("finding events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []FindingEvent
	for rows.Next() {
		var e FindingEvent
		var at int64
		var reasons string
		if err := rows.Scan(&e.FindingID, &at, &e.From, &e.To, &reasons); err != nil {
			return nil, fmt.Errorf("finding events: %w", err)
		}
		if err := json.Unmarshal([]byte(reasons), &e.Reasons); err != nil {
			return nil, fmt.Errorf("finding event reasons: %w", err)
		}
		e.At = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("finding events: %w", err)
	}
	return out, nil
}

// MatchStateByHost implements Store.
func (s *SQLite) MatchStateByHost(ctx context.Context, hostID string) (MatchState, error) {
	states, err := queryMatchStates(ctx, s.r, "WHERE asset_id = ?", hostID)
	if err != nil {
		return MatchState{}, err
	}
	if len(states) == 0 {
		return MatchState{}, ErrNotFound
	}
	return states[0], nil
}

// MatchStates implements Store.
func (s *SQLite) MatchStates(ctx context.Context) (map[string]MatchState, error) {
	states, err := queryMatchStates(ctx, s.r, "WHERE asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)")
	if err != nil {
		return nil, err
	}
	out := make(map[string]MatchState, len(states))
	for _, m := range states {
		out[m.HostID] = m
	}
	return out, nil
}

func queryMatchStates(ctx context.Context, q querier, where string, args ...any) ([]MatchState, error) {
	return selectMatchStates(ctx, q, "pending", where, args...)
}

// MatchStatesBrief implements Store.
func (s *SQLite) MatchStatesBrief(ctx context.Context) (map[string]MatchState, error) {
	states, err := selectMatchStates(ctx, s.r, "'{}'", "WHERE asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)")
	if err != nil {
		return nil, err
	}
	out := make(map[string]MatchState, len(states))
	for _, m := range states {
		out[m.HostID] = m
	}
	return out, nil
}

// selectMatchStates reads match states; pending is the column (or '{}').
func selectMatchStates(ctx context.Context, q querier, pending, where string, args ...any) ([]MatchState, error) {
	rows, err := q.QueryContext(ctx, "SELECT asset_id, computed_at, status, ecosystem, feed_gen, gaps, os_support, usage_unknown, kernel, "+pending+" FROM match_state "+
		where+" ORDER BY asset_id", args...)
	if err != nil {
		return nil, fmt.Errorf("match state: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []MatchState
	for rows.Next() {
		var m MatchState
		var at int64
		var gaps, support, kernel, pending string
		if err := rows.Scan(&m.HostID, &at, &m.Status, &m.Ecosystem, &m.FeedGen, &gaps, &support, &m.UsageUnknown, &kernel, &pending); err != nil {
			return nil, fmt.Errorf("match state: %w", err)
		}
		if err := json.Unmarshal([]byte(gaps), &m.Gaps); err != nil {
			return nil, fmt.Errorf("match state gaps: %w", err)
		}
		if err := json.Unmarshal([]byte(support), &m.OSSupport); err != nil {
			return nil, fmt.Errorf("match state OS support: %w", err)
		}
		if err := json.Unmarshal([]byte(pending), &m.Pending); err != nil {
			return nil, fmt.Errorf("match state pending: %w", err)
		}
		if err := json.Unmarshal([]byte(kernel), &m.Kernel); err != nil {
			return nil, fmt.Errorf("match state kernel: %w", err)
		}
		m.ComputedAt = time.Unix(at, 0).UTC()
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("match state: %w", err)
	}
	return out, nil
}

// OpenFindings implements Store.
func (s *SQLite) OpenFindings(ctx context.Context) ([]Finding, error) {
	return queryFindings(ctx, s.r, "WHERE closed_at IS NULL AND asset_id IN (SELECT id FROM hosts WHERE archived_at IS NULL)")
}
