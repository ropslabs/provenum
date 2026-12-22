// Package store contains the storage interface, its SQLite implementation and
// embedded migrations. The rest of the server depends only on Store, so that a
// Postgres implementation can be added later.
package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("not found")

// ErrExists is returned when a record with the same name already exists.
var ErrExists = errors.New("already exists")

// ErrArchived means the host is archived.
var ErrArchived = errors.New("host is archived")

// ErrNotDiscardable means a host has been confirmed, scanned or used, so it
// cannot be discarded (DiscardHost); the error text says why.
var ErrNotDiscardable = errors.New("host cannot be discarded")

// ErrNotArchived means the host is active; only an archived host can be
// restored or purged.
var ErrNotArchived = errors.New("host is not archived")

// ErrAlreadyInitialised is returned by Bootstrap when users already exist.
var ErrAlreadyInitialised = errors.New("already initialised")

// User is a human account.
type User struct {
	ID           string
	Name         string
	PasswordHash string // argon2id, PHC string format
	IsAdmin      bool
	CreatedAt    time.Time
}

// TokenKind says who a token is for. It limits the scopes it can carry.
type TokenKind string

// Token kinds.
const (
	TokenUser   TokenKind = "user"   // a person using the CLI
	TokenAI     TokenKind = "ai"     // an AI agent via MCP: never `approve`
	TokenIngest TokenKind = "ingest" // a host uploading its own snapshots
)

// Token is an API token. The secret itself is never stored, only its hash.
type Token struct {
	ID         string
	Name       string
	Kind       TokenKind
	Scopes     []string
	SecretHash []byte // SHA-256 of the full token
	Hint       string // first characters of the token
	UserID     string // owner, empty for tokens not tied to a user
	HostID     string // ingest tokens only
	CreatedAt  time.Time
	ExpiresAt  time.Time // zero: does not expire
	LastUsedAt time.Time // zero: never used
	RevokedAt  time.Time // zero: active
}

// SSHKey is a key pair the server uses to reach hosts. The private key is
// sealed with the master key.
type SSHKey struct {
	ID         string
	Name       string
	PublicKey  string // authorized_keys format
	PrivateEnc []byte
	CreatedAt  time.Time
}

// AuditEntry records who did what. Detail is a JSON object and never holds
// secrets.
type AuditEntry struct {
	At     time.Time
	Actor  string
	Action string
	Target string
	Detail string
}

// Bootstrap is everything `provenum init` creates, written in one transaction.
type Bootstrap struct {
	Admin  User
	Token  Token
	SSHKey SSHKey
	Audit  []AuditEntry
}

// HostMode is how the server collects a host's inventory.
type HostMode string

// Collection modes (ARCHITECTURE §4.1).
const (
	ModeSSHInstalled HostMode = "ssh-installed" // forced command, provenum-collect package on the host
	ModeSSHTemporary HostMode = "ssh-temporary" // binary copied per run (evaluation)
	ModeUpload       HostMode = "upload"        // the host posts snapshots with an ingest token
)

// KeyStatus is the state of a host's SSH host key.
type KeyStatus string

// Host key states. Only "confirmed" hosts are ever scanned.
const (
	KeyConfirmed KeyStatus = "confirmed"
	KeyPending   KeyStatus = "pending_host_key"  // no key confirmed yet
	KeyMismatch  KeyStatus = "host_key_mismatch" // the host offered another key than the confirmed one
	KeyNone      KeyStatus = "none"              // upload hosts: no SSH
)

// Host is a configured host record.
type Host struct {
	ID          string
	Name        string
	Address     string
	Port        int
	User        string
	Mode        HostMode
	Labels      []string
	HostKey     string   // the confirmed host key (authorized_keys format); "" if none
	OfferedKeys []string // keys the host offered at the last key scan or mismatch
	KeyStatus   KeyStatus
	KeyError    string // why the last key scan failed
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// ArchivedAt is set for an archived host: it is not collected and
	// uploads nothing, but its inventory and journal are kept until purged.
	ArchivedAt time.Time
}

// Archived reports whether the host is archived.
func (h Host) Archived() bool { return !h.ArchivedAt.IsZero() }

// Purged counts what PurgeHost removed.
type Purged struct {
	HostID         string
	JournalEntries int64
	Workloads      int64
	Components     int64
	ScanRuns       int64
}

// ScanRun is one collection attempt for a host.
type ScanRun struct {
	ID         int64
	HostID     string
	Trigger    string // manual, schedule
	StartedAt  time.Time
	FinishedAt time.Time
	Status     string // ok, failed
	Error      string
	Duration   time.Duration
}

// Snapshot is the latest snapshot of a host, as received.
type Snapshot struct {
	HostID      string
	CollectedAt time.Time
	ReceivedAt  time.Time
	JSON        []byte // uncompressed
}

// Store is the server's persistence. Implementations serialise writes.
type Store interface {
	Ping(ctx context.Context) error
	Close() error

	// Bootstrap writes the initial admin user, token and SSH key. It fails
	// with ErrAlreadyInitialised if any user exists.
	Bootstrap(ctx context.Context, b Bootstrap) error
	Initialised(ctx context.Context) (bool, error)

	UserByID(ctx context.Context, id string) (User, error)
	UserByName(ctx context.Context, name string) (User, error)

	// CreateSession stores a web UI session and deletes expired ones;
	// SessionByHash finds one by the SHA-256 of its secret (ErrNotFound),
	// expired or not; DeleteSession ends one.
	CreateSession(ctx context.Context, se Session) error
	SessionByHash(ctx context.Context, hash []byte) (Session, error)
	DeleteSession(ctx context.Context, id string) error

	CreateToken(ctx context.Context, t Token, audit AuditEntry) error
	TokenByHash(ctx context.Context, hash []byte) (Token, error)
	ListTokens(ctx context.Context) ([]Token, error)
	RevokeToken(ctx context.Context, id string, at time.Time, audit AuditEntry) error
	// TouchToken records a use of the token, at most once per interval, so
	// that reads do not turn into a write per request.
	TouchToken(ctx context.Context, id string, at time.Time, interval time.Duration) error

	SSHKeyByName(ctx context.Context, name string) (SSHKey, error)

	// CreateHost fails with ErrExists if the name is taken.
	CreateHost(ctx context.Context, h Host, audit AuditEntry) error
	// UpdateHost replaces the record with h.ID; audit is optional (key scan
	// results are not audited, key confirmations are).
	UpdateHost(ctx context.Context, h Host, audit *AuditEntry) error
	HostByName(ctx context.Context, name string) (Host, error)
	HostByID(ctx context.Context, id string) (Host, error)
	// ReplaceIngestToken revokes the host's active ingest tokens and stores
	// t (bound to t.HostID) in one transaction; it returns how many it revoked.
	ReplaceIngestToken(ctx context.Context, t Token, audit AuditEntry) (int, error)
	// ListHosts returns all hosts, archived ones included (see Host.Archived).
	ListHosts(ctx context.Context) ([]Host, error)
	// ArchiveHost stops all collection from a host and revokes its tokens;
	// its inventory and journal stay. It fails with ErrArchived if the host
	// already is archived.
	ArchiveHost(ctx context.Context, name string, audit AuditEntry) (Host, error)
	// RestoreHost makes an archived host active again (ErrNotArchived if it
	// is not archived). Its ingest tokens stay revoked.
	RestoreHost(ctx context.Context, name string, audit AuditEntry) (Host, error)
	// PurgeHost removes an archived host with all its data, journal
	// included, and writes the audit entry audit returns for what was
	// removed. It fails with ErrNotArchived for an active host.
	PurgeHost(ctx context.Context, name string, audit func(Purged) AuditEntry) (Purged, error)
	// DiscardHost removes a host that never took part in anything: active,
	// SSH installed mode, its host key never confirmed (not even once), no scan
	// run, no snapshot or inventory, no token. Otherwise it removes nothing and
	// fails with ErrNotDiscardable, naming the reason. It is for a mistyped
	// address; it needs no archiving first, and it is audited (ADR 0019).
	DiscardHost(ctx context.Context, name string, audit AuditEntry) error

	// RecordScan stores a scan run and, if snap is not nil, replaces the
	// host's latest snapshot, in one transaction.
	RecordScan(ctx context.Context, run ScanRun, snap *Snapshot) error
	// LastScans returns the latest scan run of every host that has one.
	LastScans(ctx context.Context) (map[string]ScanRun, error)
	// LatestSnapshot returns the host's latest raw snapshot. It is kept for
	// the life of the host (ingest does not consume it), so that findings can
	// be recomputed from it.
	LatestSnapshot(ctx context.Context, hostID string) (Snapshot, error)
	// PruneScanRuns removes the host's scan runs that started before before,
	// except its latest run, and returns how many it removed.
	PruneScanRuns(ctx context.Context, hostID string, before time.Time) (int64, error)

	// Ingest runs fn in one write transaction with read access to the host's
	// current inventory and writes the changes it returns (none if nil). It
	// fails with ErrNotFound if the host does not exist.
	Ingest(ctx context.Context, hostID string, fn func(Inventory) (*InventoryChanges, error)) error
	// RecordCollectFailure marks every collector of the host failed with msg
	// (the host could not be collected at all); no inventory data changes.
	RecordCollectFailure(ctx context.Context, hostID string, at time.Time, msg string) error
	AssetByHost(ctx context.Context, hostID string) (Asset, error)
	ListAssets(ctx context.Context) (map[string]Asset, error)
	CoverageByHost(ctx context.Context, hostID string) ([]Coverage, error)
	ListCoverage(ctx context.Context) (map[string][]Coverage, error)
	WorkloadsByHost(ctx context.Context, hostID string) ([]Workload, error)
	ComponentsByHost(ctx context.Context, hostID string, scope int64) ([]Component, error)
	// SharedMachineIDs maps each host to the other hosts reporting the same
	// machine ID (cloned VMs, golden images).
	SharedMachineIDs(ctx context.Context) (map[string][]string, error)
	Journal(ctx context.Context, q JournalQuery) ([]JournalEntry, error)
	PruneJournal(ctx context.Context, before time.Time) (int64, error)

	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)
	// AppendAudit writes one audit entry on its own, for an event that
	// changes nothing else (a refused password).
	AppendAudit(ctx context.Context, a AuditEntry) error

	// Feeds (ADR 0011). An import writes a new generation of the feed's
	// rows, which is never read until CommitFeedImport makes it current.
	// Only one import per feed may run at a time.

	// FeedStates returns the state of every feed that has one.
	FeedStates(ctx context.Context) (map[string]FeedState, error)
	// BeginFeedImport removes rows left by earlier rejected imports and
	// returns the generation the new import writes.
	BeginFeedImport(ctx context.Context, feed string) (int64, error)
	// CommitFeedImport makes st.Gen the feed's current generation and
	// stores st, in one transaction, if check accepts the import against
	// the previous state; an audit entry check returns is written with it.
	// A refusal is returned wrapped in ErrFeedRejected, and the previous
	// generation stays current.
	CommitFeedImport(ctx context.Context, st FeedState, check func(prev FeedState) (*AuditEntry, error)) error
	// RecordFeedAttempt records a fetch that imported nothing: with
	// fetchErr "" the data was unchanged at the source (the feed counts as
	// current), otherwise the fetch or import failed.
	RecordFeedAttempt(ctx context.Context, feed string, at time.Time, fetchErr string) error
	// PruneFeed removes the rows of every generation but the current one.
	PruneFeed(ctx context.Context, feed string) (int64, error)

	// InsertSecuritySupport adds entries to generation gen of the
	// debian-security-support feed.
	InsertSecuritySupport(ctx context.Context, gen int64, entries []SecuritySupport) error
	// SecuritySupport returns the current entries of one Debian release
	// ("12"), in list order.
	SecuritySupport(ctx context.Context, release string) ([]SecuritySupport, error)
	// InsertKEV adds entries to generation gen of the KEV feed.
	InsertKEV(ctx context.Context, gen int64, entries []KEVEntry) error
	// KEV returns the current KEV entries of the given CVEs.
	KEV(ctx context.Context, cves []string) (map[string]KEVEntry, error)
	// InsertDebianAdvisories adds rows to generation gen of the Debian
	// Security Tracker feed.
	InsertDebianAdvisories(ctx context.Context, gen int64, rows []DebianAdvisory) error
	// DebianAdvisories returns the current tracker rows of the given source
	// packages in one release, ordered by source and advisory.
	DebianAdvisories(ctx context.Context, release string, sources []string) ([]DebianAdvisory, error)
	// InsertUbuntuAdvisories adds rows to generation gen of the ubuntu-osv
	// feed.
	InsertUbuntuAdvisories(ctx context.Context, gen int64, rows []UbuntuAdvisory) error
	// InsertUbuntuKernelAdvisories adds kernel rows to generation gen of the
	// ubuntu-osv feed.
	InsertUbuntuKernelAdvisories(ctx context.Context, gen int64, rows []UbuntuKernelAdvisory) error

	// CarryFeedReleases copies the rows of releases from generation from to
	// generation to of a feed with releases (frozen releases, ADR 0011), and
	// returns the rows copied per release.
	CarryFeedReleases(ctx context.Context, feed string, from, to int64, releases []string) (map[string]int64, error)

	// ReleaseInUse reports whether an active (not archived) host runs a
	// release: one of the OS IDs with the codename, or with byVersionID the
	// VERSION_ID (Ubuntu's 24.04).
	ReleaseInUse(ctx context.Context, osIDs []string, release string, byVersionID bool) (bool, error)

	// InsertEPSS adds scores to generation gen of the EPSS feed.
	InsertEPSS(ctx context.Context, gen int64, scores []EPSSScore) error
	// EPSS returns the current scores of the CVEs that have one.
	EPSS(ctx context.Context, cves []string) (map[string]EPSSScore, error)

	// InsertEOLReleases adds rows to generation gen of the endoflife.date
	// feed.
	InsertEOLReleases(ctx context.Context, gen int64, rows []EOLRelease) error
	// EOLReleases returns the current release cycles of one product, in the
	// source's order (newest first).
	EOLReleases(ctx context.Context, product string) ([]EOLRelease, error)

	// Findings (ARCHITECTURE §5.3, ADR 0010).

	// MatchHost runs fn in one write transaction with read access to the
	// host's inventory, findings and the current advisory data, and writes
	// the changes it returns (none if nil).
	MatchHost(ctx context.Context, hostID string, fn func(MatchView) (*FindingChanges, error)) error
	// FindingsByHost returns all findings of a host, open and closed.
	FindingsByHost(ctx context.Context, hostID string) ([]Finding, error)
	// FindingsByIDs returns the findings with the given IDs, open or
	// closed; IDs that do not exist are left out.
	FindingsByIDs(ctx context.Context, ids []int64) ([]Finding, error)
	// FindingEvents returns a finding's state changes, oldest first.
	FindingEvents(ctx context.Context, findingID int64) ([]FindingEvent, error)
	// MatchStateByHost returns what the host's latest match was based on
	// (ErrNotFound if it was never matched).
	MatchStateByHost(ctx context.Context, hostID string) (MatchState, error)
	// MatchStates returns the latest match state of every active host.
	MatchStates(ctx context.Context) (map[string]MatchState, error)
	// AllHostUpdates returns the pending-update summary of every active
	// host whose updates were computed (the Assets view).
	AllHostUpdates(ctx context.Context) (map[string]*HostUpdates, error)
	// HostCounts counts the workloads of every host: containers, running
	// containers, active services.
	HostCounts(ctx context.Context) (map[string]HostCounts, error)
	// ContainerCounts counts per container of the active hosts (by
	// workload ID) its packages, those not from the distribution by
	// origin, and its open findings.
	ContainerCounts(ctx context.Context) (map[int64]ContainerCounts, error)
	// ContainerSources counts a container's open findings per source
	// package.
	ContainerSources(ctx context.Context, hostID string, scope int64) ([]SourceCount, error)
	// MatchStatesBrief is MatchStates without what the hosts need apart
	// from their findings (Pending): what the summary reads.
	MatchStatesBrief(ctx context.Context) (map[string]MatchState, error)
	// OpenFindings returns the open findings of every active host. Tests
	// only: at scale they do not fit in memory; use EachOpenFinding.
	OpenFindings(ctx context.Context) ([]Finding, error)
	// EachOpenFinding calls fn with the open findings of active hosts that
	// q selects, one at a time, in q's order.
	EachOpenFinding(ctx context.Context, q FindingQuery, fn func(Finding) error) error
	// OpenAdvisories returns the distinct advisories of the open findings q
	// selects, sorted.
	OpenAdvisories(ctx context.Context, q FindingQuery) ([]string, error)
	// PutOverview stores the overview computed with the actions: in full
	// (data) and without its long lists (summary).
	PutOverview(ctx context.Context, summary, data []byte, at time.Time) error
	// Overview returns the stored overview, in full or the summary, and
	// when it was computed (ErrNotFound before the first).
	Overview(ctx context.Context, full bool) ([]byte, time.Time, error)

	// Actions (ARCHITECTURE §5.4).

	// ApplyActions makes want the open actions within a scope, matched by
	// key: new ones open, changed ones are updated, closed ones reopen with
	// their ID, and open ones in scope missing from want close. inScope
	// reports whether a key belongs to the recomputed scope; nil: every key.
	ApplyActions(ctx context.Context, want []Action, inScope func(key string) bool, now time.Time) (ActionChanges, error)
	// ActionCounts counts the open actions with an active target, by
	// priority, and the active hosts they target.
	ActionCounts(ctx context.Context) (ActionCounts, error)
	// Actions returns the open actions, or all with closed.
	Actions(ctx context.Context, closed bool) ([]Action, error)
	// ActionsBrief returns the open actions, or all with closed, with only
	// the host of each target (the queue, level 1).
	ActionsBrief(ctx context.Context, closed bool) ([]Action, error)
	// ActionByID returns one action (ErrNotFound if there is none).
	ActionByID(ctx context.Context, id string) (Action, error)
	// OpenActionsOfKind returns the open actions of one kind, with their
	// targets (the image actions of a container).
	OpenActionsOfKind(ctx context.Context, kind string) ([]Action, error)

	// The operator's watchlist (ADR 0015).

	// AddWatch stores an entry and the audit entry audit returns for it
	// (with its new ID), in one transaction; ErrExists if the same kind and
	// value is on the list.
	AddWatch(ctx context.Context, e WatchEntry, audit func(WatchEntry) AuditEntry) (WatchEntry, error)
	// Watchlist returns every entry, oldest first.
	Watchlist(ctx context.Context) ([]WatchEntry, error)
	// RemoveWatch removes an entry (ErrNotFound if there is none) and writes
	// the audit entry audit returns for it.
	RemoveWatch(ctx context.Context, id int64, audit func(WatchEntry) AuditEntry) (WatchEntry, error)
	// PackageSources says whether name is an installed package's source
	// package, and else which source packages build the installed binary
	// packages called name.
	PackageSources(ctx context.Context, name string) (isSource bool, sources []string, err error)

	// The "where does it run?" search (ADR 0015), over the active hosts.

	// WhereComponents returns the packages of hosts and containers that
	// match q.
	WhereComponents(ctx context.Context, q ComponentQuery) ([]HostComponent, error)
	// WherePackageUsers returns what uses the named binary packages:
	// host -> package -> users.
	WherePackageUsers(ctx context.Context, packages []string) (map[string]PackageUsers, error)
	// WherePackageOrigins returns the named binary packages that are not
	// from the distribution: host -> origins.
	WherePackageOrigins(ctx context.Context, packages []string) (map[string][]PackageOrigin, error)
	// PackageOriginsByHost returns a host's packages that are not from the
	// distribution, of the host and its containers.
	PackageOriginsByHost(ctx context.Context, hostID string) ([]PackageOrigin, error)
	// WhereUsedBy returns the packages a unit or process (by name, a GLOB
	// pattern when glob) uses: host -> package -> users.
	WhereUsedBy(ctx context.Context, pattern string, glob bool) (map[string]PackageUsers, error)
	// WhereWorkloads returns the units or containers (kind), with names
	// only those with one of the names (GLOB patterns when glob).
	WhereWorkloads(ctx context.Context, kind string, names []string, glob bool) ([]HostWorkload, error)
	// WhereOpenFindings returns the open findings of an advisory and of
	// source packages.
	WhereOpenFindings(ctx context.Context, sources []string, advisory string) ([]Finding, error)
	// WhereOpenFindingBriefs returns what the search counts of the open
	// findings of source packages (advisory sources).
	WhereOpenFindingBriefs(ctx context.Context, sources []string) ([]FindingBrief, error)
	// DebianAdvisoryRows returns the current tracker rows of one advisory,
	// in every release.
	DebianAdvisoryRows(ctx context.Context, advisory string) ([]DebianAdvisory, error)
	// UbuntuAdvisoryRows returns the current ubuntu-osv rows of one
	// advisory, in every release and archive (kernel rows apart).
	UbuntuAdvisoryRows(ctx context.Context, advisory string) ([]UbuntuAdvisory, error)
	// UbuntuAdvisoriesOf returns the current ubuntu-osv rows of several
	// advisories, in every release and archive (kernel rows apart),
	// ordered by release, source, advisory and archive.
	UbuntuAdvisoriesOf(ctx context.Context, advisories []string) ([]UbuntuAdvisory, error)
	// UbuntuKernelAdvisoryRows returns the current ubuntu-osv kernel rows
	// of one advisory, in every release and archive.
	UbuntuKernelAdvisoryRows(ctx context.Context, advisory string) ([]UbuntuKernelAdvisory, error)
}
